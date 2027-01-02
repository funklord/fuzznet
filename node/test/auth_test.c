/*
 * auth_test -- who may log in, sec 1737, against a store of estate cells
 * in an array and a real BLAKE2b and Argon2id: a login kept and answered
 * with its attributes; a wrong password, no password and no login refused,
 * each said why; a login for one audience refused for another; a key that
 * holds the audience's login capability admitted by the chain, and the
 * same key refused once it does not; a device answered as its person's
 * root; an outside authority asked only for a principal kept nowhere;
 * removing a login withdrawing it; the list by principal; every decision
 * told; malformed lines refused; and a remote caller denied. Stage 2: a
 * relay asking named hosts, the question and verdict through their line
 * forms; k of n admitted and refused; a host without the answer capability
 * not heard; and the offline bound -- this host's own copy while a decider
 * answered within it, a refusal past it.
 */

#include "../auth.h"
#include "../challenge_mschap.h"
#include "../password_monocypher.h"
#include "../../chain/service.h"
#include "../../session/hash_monocypher.h"

#include <monocypher.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                         \
	do {                                                                      \
		checks++;                                                         \
		if (!(cond)) {                                                    \
			failures++;                                               \
			fprintf(stderr, "  FAIL auth_test.c:%d: %s\n", __LINE__, what); \
		}                                                                 \
	} while (0)

#define CELLS 64
static struct {
	char key[80];
	uint8_t value[300];
	size_t len;
	int used;
} cells[CELLS];

static fzn_hash_ops_t hash;
static uint8_t device[32], person[32], stranger[32], self[32];
static int device_granted, device_lost, device_nobody, outside_asked, told;
/* THE OTHER HOSTS, stage 2: A and B decide; C may not answer. */
static uint8_t host_a[32], host_b[32], host_c[32], host_d[32];
static size_t group_n;
static int a_refuses, a_lies, c_asked, silent_a, silent_b, silent_c, relayed;
static char decide_value[400];
static uint64_t clock_ms = 1000000u, heard;
static fzn_node_auth_verdict_t last;

static int get(void *ctx, const char *key, size_t key_len, uint8_t *value, size_t *value_len)
{
	int i;

	(void)ctx;
	for (i = 0; i < CELLS; i++)
		if (cells[i].used && strlen(cells[i].key) == key_len && !memcmp(cells[i].key, key, key_len)) {
			memcpy(value, cells[i].value, cells[i].len);
			*value_len = cells[i].len;
			return 1;
		}
	return 0;
}

static const char *put(void *ctx, const char *key, size_t key_len, int set, const uint8_t *value,
                       size_t value_len)
{
	int i, free_at = -1;

	(void)ctx;
	if (value_len > 256u || key_len >= sizeof(cells[0].key))
		return "out of shape";
	for (i = 0; i < CELLS; i++) {
		if (cells[i].used && strlen(cells[i].key) == key_len && !memcmp(cells[i].key, key, key_len))
			break;
		if (!cells[i].used && free_at < 0)
			free_at = i;
	}
	if (i == CELLS) {
		if (!set)
			return NULL;
		if (free_at < 0)
			return "full";
		i = free_at;
	}
	if (!set) {
		cells[i].used = 0;
		return NULL;
	}
	memcpy(cells[i].key, key, key_len);
	cells[i].key[key_len] = '\0';
	memcpy(cells[i].value, value, value_len);
	cells[i].len = value_len;
	cells[i].used = 1;
	return NULL;
}

static int each(void *ctx, const char *prefix, size_t prefix_len,
                void (*fn)(void *, const char *, size_t, const uint8_t *, size_t), void *fn_ctx)
{
	int i;

	(void)ctx;
	for (i = CELLS - 1; i >= 0; i--)
		if (cells[i].used && !strncmp(cells[i].key, prefix, prefix_len))
			fn(fn_ctx, cells[i].key, strlen(cells[i].key), cells[i].value, cells[i].len);
	return 1;
}

static int whose(void *ctx, const uint8_t key[32], uint8_t root[32])
{
	if (device_lost)
		return 0;
	(void)ctx;
	if (device_nobody && !memcmp(key, device, 32)) {
		memset(root, 0, 32);
		return 1;
	}
	if (memcmp(key, device, 32) != 0)
		return 0;
	memcpy(root, person, 32);
	return 1;
}

/* WHETHER THIS HOST HAS YET TO HEAR who was taken back, sec 2331. */
static int not_heard;

static int unheard(void *ctx)
{
	(void)ctx;
	return not_heard;
}

static int login_capability(void *ctx, const char *audience, size_t len, fzn_cap_id_t *out)
{
	(void)ctx;
	return fzn_node_auth_login_capability(FZN_SERVICE_NODE, FZN_PRODUCT_TEST, audience, len, &hash,
	                                      out)
	       == FZN_CHAIN_OK;
}

static int answer_capability(void *ctx, const char *audience, size_t len, fzn_cap_id_t *out)
{
	(void)ctx;
	return fzn_node_auth_capability(FZN_SERVICE_NODE, FZN_PRODUCT_TEST, audience, len, &hash, out)
	       == FZN_CHAIN_OK;
}

static int holds(void *ctx, const uint8_t key[32], const fzn_cap_id_t *capability)
{
	fzn_cap_id_t network;

	(void)ctx;
	if (answer_capability(NULL, "network", 7u, &network)
	    && !memcmp(capability->b, network.b, sizeof(network.b)))
		return !memcmp(key, host_a, 32) || !memcmp(key, host_b, 32) || !memcmp(key, host_d, 32);
	return device_granted && memcmp(key, device, 32) == 0 && login_capability(NULL, "network", 7u, &network)
	       && memcmp(capability->b, network.b, sizeof(network.b)) == 0;
}

static size_t make(void *ctx, const uint8_t *password, size_t len, char *out, size_t cap)
{
	/* ANOTHER EACH TIME, as a node's: the same password twice is two verifiers. */
	static uint8_t salt[FZN_PASSWORD_MONOCYPHER_SALT] = { 7, 7, 7 };

	(void)ctx;
	salt[3]++;
	return fzn_password_monocypher_make(password, len, salt, FZN_PASSWORD_MONOCYPHER_KIB_MIN, 1u,
	                                    out, cap);
}

static int hashed;

/* WHAT A CHECK TAKES by the test's clock, sec 1750. */
static uint64_t check_ms;
static int hashed_nobody;
static char guessed_who[128];
static uint32_t guessed_wrong;
static uint32_t guessed_locked;
static void guessed(void *ctx, const char *principal, uint32_t wrong, uint32_t locked)
{
	(void)ctx;
	(void)snprintf(guessed_who, sizeof(guessed_who), "%s", principal);
	guessed_wrong = wrong;
	guessed_locked = locked;
}

static int check(void *ctx, const uint8_t *verifier, size_t verifier_len, const uint8_t *password,
                 size_t len)
{
	(void)ctx;
	hashed++;
	clock_ms += check_ms;
	if (!verifier)
		hashed_nobody++;
	return fzn_password_monocypher_check(verifier, verifier_len, password, len);
}

static int outside(void *ctx, const fzn_node_auth_question_t *q, fzn_node_auth_verdict_t *v)
{
	(void)ctx;
	outside_asked++;
	if (strcmp(q->principal, "radius:corp/bob") != 0)
		return 0;
	v->admit = q->credential_len == 6u && !memcmp(q->credential, "hunter", 6u);
	(void)snprintf(v->attributes, sizeof(v->attributes), "vlan=30");
	return 1;
}

static void decided(void *ctx, const fzn_node_auth_verdict_t *v)
{
	(void)ctx;
	told++;
	last = *v;
}

static fzn_node_auth_t auth;
/* What another host decides with: the same logins, every host holds them. */
static fzn_node_auth_t other;

/* THIS HOST'S SEALED CELLS, sec 1752, opened; nothing of them is here while
 * this host is no authority. */
static struct {
	char key[80];
	uint8_t value[100];
	size_t len;
} sealed_cells[CELLS];
static int authority_here = 1, sealed_n;
static const char *seal_refuses;
static size_t authorities_n;
static uint8_t authority[4][32];

static int sealed_at(const char *key, size_t key_len)
{
	int i;

	for (i = 0; i < sealed_n; i++)
		if (strlen(sealed_cells[i].key) == key_len && !memcmp(sealed_cells[i].key, key, key_len))
			return i;
	return -1;
}

static const char *seal(void *ctx, const char *key, size_t key_len, const uint8_t *value, size_t len)
{
	int i = sealed_at(key, key_len);

	(void)ctx;
	if (seal_refuses)
		return seal_refuses;
	if (len > 76u)
		return "a sealed value is at most 76 bytes";
	if (i < 0 && sealed_n == CELLS)
		return "the fixture is full";
	if (i < 0)
		i = sealed_n++;
	memcpy(sealed_cells[i].key, key, key_len);
	sealed_cells[i].key[key_len] = '\0';
	memcpy(sealed_cells[i].value, value, len);
	sealed_cells[i].len = len;
	return NULL;
}

static const char *unseal(void *ctx, const char *key, size_t key_len)
{
	int i = sealed_at(key, key_len);

	(void)ctx;
	if (i >= 0)
		sealed_cells[i] = sealed_cells[--sealed_n];
	return NULL;
}

static int on_its_way;
static int elsewhere(void *ctx, const char *key, size_t key_len)
{
	(void)ctx;
	return on_its_way && sealed_at(key, key_len) >= 0;
}

static size_t authorities(void *ctx, const char *audience, size_t len, int others, uint8_t (*out)[32],
                          size_t cap)
{
	size_t i;

	/* THIS HOST AN AUTHORITY, and A the other. */
	if (others) {
		memcpy(out[0], host_a, 32);
		return 1;
	}

	(void)ctx;
	(void)audience;
	(void)len;
	for (i = 0; i < authorities_n && i < cap; i++)
		memcpy(out[i], authority[i], 32);
	return i;
}

static int self_lacks, unsealed_at_a;
static const char *hb_hex(void)
{
	static char hb[65];
	int i;

	for (i = 0; i < 32; i++)
		(void)snprintf(hb + 2 * i, 3u, "%02x", host_b[i]);
	return hb;
}

static int here(void *ctx, const char *key, size_t key_len, uint8_t *value, size_t *value_len)
{
	int i;

	(void)ctx;
	if (key_len == 11u && !memcmp(key, "auth/decide", 11u)) {
		if (!decide_value[0])
			return 0;
		*value_len = strlen(decide_value);
		memcpy(value, decide_value, *value_len);
		return 1;
	}
	/* THE HOST'S OWN CELL FIRST, then the estate's. */
	if (authority_here && !self_lacks && (i = sealed_at(key, key_len)) >= 0) {
		memcpy(value, sealed_cells[i].value, sealed_cells[i].len);
		*value_len = sealed_cells[i].len;
		return 1;
	}
	return get(NULL, key, key_len, value, value_len);
}

/* THE WIRE'S TWO FORMS: the question as a line, answered by the other
 * host's `auth` procedure body, its verdict read back. */
static int relay(void *ctx, const uint8_t host[32], const fzn_node_auth_question_t *q,
                 fzn_node_auth_verdict_t *v)
{
	uint8_t asked[FZN_AUTH_WIRE_MAX], answer[FZN_AUTH_WIRE_MAX];
	size_t n;

	(void)ctx;
	c_asked += !memcmp(host, host_c, 32);
	if (!memcmp(host, host_d, 32))
		return 0; /* never answers */
	if (unsealed_at_a && !memcmp(host, host_a, 32)) {
		(void)snprintf(v->why, sizeof(v->why), "%s", unsealed_at_a == 2 ? FZN_AUTH_WHY_UNHEARD : FZN_AUTH_WHY_UNSEALED);
		return 1;
	}
	if (a_refuses && !memcmp(host, host_a, 32)) {
		(void)snprintf(v->why, sizeof(v->why), "withdrawn");
		return 1;
	}
	if ((!memcmp(host, host_a, 32) && silent_a) || (!memcmp(host, host_b, 32) && silent_b)
	    || (!memcmp(host, host_c, 32) && silent_c))
		return 0;
	relayed++;
	other.self = host;
	n = fzn_node_auth_question_write(q, asked, sizeof(asked));
	if (!n)
		return 0;
	{
		const int lacks = self_lacks;

		self_lacks = 0; /* what A holds is not what this host does */
		n = fzn_node_auth_answer(&other, self, asked, n, answer, sizeof(answer));
		self_lacks = lacks;
	}
	if (!n || !fzn_node_auth_verdict_read(answer, n, v))
		return 0;
	/* A IN SOMEBODY ELSE'S HANDS, sec 2223: as whom, and with what, is its own. */
	if (a_lies && v->admit && !memcmp(host, host_a, 32)) {
		if (a_lies == 1)
			(void)snprintf(v->principal, sizeof(v->principal), "login:boss");
		else
			(void)snprintf(v->attributes, sizeof(v->attributes), "zone=admin");
	}
	return 1;
}

/* THE HOSTS OF `deciders`, stage 2: this host, then A and B. */
static size_t group_hosts(void *ctx, const char *name, size_t len, uint8_t (*out)[32], size_t cap)
{
	const uint8_t *all[3] = { self, host_a, host_b };
	size_t i;

	(void)ctx;
	if (len != 8u || memcmp(name, "deciders", 8u) != 0)
		return 0;
	for (i = 0; i < group_n && i < cap; i++)
		memcpy(out[i], all[i], 32);
	return i;
}

static uint64_t now_ms(void *ctx)
{
	(void)ctx;
	return clock_ms;
}

/* A QUESTION FROM ANOTHER HOST, `AUDIENCE password PRINCIPAL PASSWORD`, asked
 * and answered between hosts, its verdict as `ask login` would say it. */
static size_t answer_to(const fzn_node_auth_t *to, const uint8_t from[32], const char *line, char *out,
                        size_t cap)
{
	char audience[20], principal[120], password[130], decider[65];
	uint8_t wire[FZN_AUTH_WIRE_MAX];
	fzn_node_auth_question_t q;
	fzn_node_auth_verdict_t v;
	size_t n, i;

	if (sscanf(line, "%19s password %119s %129s", audience, principal, password) != 3)
		return 0;
	memset(&q, 0, sizeof(q));
	q.audience = audience;
	q.principal = principal;
	q.method = "password";
	q.credential = (const uint8_t *)password;
	q.credential_len = strlen(password);
	n = fzn_node_auth_question_write(&q, wire, sizeof(wire));
	n = n ? fzn_node_auth_answer(to, from, wire, n, wire, sizeof(wire)) : 0u;
	if (!n || !fzn_node_auth_verdict_read(wire, n, &v))
		return 0;
	for (i = 0; i < 32u; i++)
		(void)snprintf(decider + 2u * i, 3u, "%02x", v.decider[i]);
	for (i = 0; v.why[i]; i++)
		if (v.why[i] == ' ')
			v.why[i] = '+';
	n = (size_t)(v.busy      ? snprintf(out, cap, "ok busy %u %s\n", v.busy, decider)
	             : v.admit   ? snprintf(out, cap, "ok admit %s %s %s\n", v.principal, v.source, decider)
	                         : snprintf(out, cap, "ok refuse %s %s\n", v.why, decider));
	return n;
}

static size_t say(fzn_origin_t origin, const char *line, char *reply, size_t cap)
{
	fzn_request_t request;

	if (!fzn_vocabulary_split((const uint8_t *)line, strlen(line), &request))
		return 0;
	return fzn_node_auth_local(&auth, origin, &request, reply, cap);
}

static int said(const char *line, const char *want)
{
	char reply[4096];
	size_t n = say(FZN_ORIGIN_SAME_USER, line, reply, sizeof(reply));

	if (n && n < sizeof(reply) && !strcmp(reply, want))
		return 1;
	fprintf(stderr, "  %s\n    -> %s", line, n ? reply : "(nothing)\n");
	return 0;
}

/* THE SAME QUESTION A STEP AT A TIME, sec 2050: each host named asked by the
 * caller as it comes, `*steps` of them, and the answer `want` word for word. */
static int stepped(const char *line, const char *want, int *steps)
{
	static const char ASK[] = "ask login ";
	fzn_node_auth_deciding_t *d = fzn_node_auth_ask_begin(&auth, (const uint8_t *)line + sizeof(ASK) - 1u,
	                                                      strlen(line) - (sizeof(ASK) - 1u));
	const fzn_node_auth_question_t *q = NULL;
	uint8_t host[32];
	char reply[4096];
	size_t n;

	*steps = 0;
	if (!d)
		return 0;
	while (fzn_node_auth_ask_next(d, host, &q)) {
		fzn_node_auth_verdict_t v;

		memset(&v, 0, sizeof(v));
		(*steps)++;
		fzn_node_auth_ask_took(d, relay(NULL, host, q, &v) ? &v : NULL);
	}
	n = fzn_node_auth_ask_said(d, reply, sizeof(reply));
	fzn_node_auth_ask_end(d);
	if (n && n < sizeof(reply) && !strcmp(reply, want))
		return 1;
	fprintf(stderr, "  %s, stepped\n    -> %s", line, n ? reply : "(nothing)\n");
	return 0;
}

static void hex(char *out, const uint8_t *in)
{
	int i;

	for (i = 0; i < 32; i++)
		(void)sprintf(out + 2 * i, "%02x", in[i]);
}

int main(void)
{
	char line[512], want[512], dev_hex[65], person_hex[65], stranger_hex[65], self_hex[65];
	fzn_cap_id_t answer, login, admin;
	char reply[4096];

	fzn_hash_monocypher_init(&hash);
	memset(device, 0xd1, 32);
	memset(person, 0x9e, 32);
	memset(stranger, 0x5a, 32);
	memset(self, 0x11, 32);
	hex(dev_hex, device);
	hex(person_hex, person);
	hex(stranger_hex, stranger);
	hex(self_hex, self);
	auth.get = get;
	auth.put = put;
	auth.each = each;
	auth.whose = whose;
	auth.holds = holds;
	auth.login_capability = login_capability;
	auth.verifier_make = make;
	auth.verifier_check = check;
	auth.decided = decided;
	auth.here = here;
	auth.seal = seal;
	auth.unseal = unseal;
	auth.hash = &hash;
	auth.self = self;

	/* THE CAPABILITIES ARE THREE: answering for an audience, logging in to
	 * it, and admin -- none the same as another (property 5). */
	CHECK(fzn_node_auth_capability(FZN_SERVICE_NODE, FZN_PRODUCT_TEST, "network", 7u, &hash, &answer)
	              == FZN_CHAIN_OK
	              && login_capability(NULL, "network", 7u, &login)
	              && fzn_service_capability(FZN_SERVICE_NODE, FZN_PRODUCT_TEST,
	                                        (const uint8_t *)"fuzznet.admin", 13u, &hash, &admin)
	                         == FZN_CHAIN_OK
	              && memcmp(answer.b, login.b, 32) && memcmp(answer.b, admin.b, 32)
	              && memcmp(login.b, admin.b, 32),
	      "the capability to answer, to log in and admin were not three");
	CHECK(fzn_node_auth_capability(FZN_SERVICE_NODE, FZN_PRODUCT_TEST, "Net", 3u, &hash, &answer)
	              == FZN_CHAIN_ERR_MALFORMED,
	      "an audience out of shape was named a capability");

	/* A LOGIN KEPT, unrelated to fuzznet: no key, no device. */
	CHECK(said("set login network login:alice zone=guest vlan=20", "ok\n"), "a login was not kept");
	CHECK(said("set login-password login:alice s3cret%20pw", "ok\n"), "a password was not kept");
	CHECK(said("ask login network password login:alice s3cret%20pw",
	           "ok admit login:alice kept 1111111111111111111111111111111111111111111111111111111111111111 "
	           "zone=guest%20vlan=20\n")
	              && told == 1 && last.admit && !strcmp(last.source, "kept"),
	      "a kept login with its password was not admitted with its attributes, or not told");
	{
		int i, plain = 0;

		for (i = 0; i < CELLS; i++)
			if (cells[i].used) {
				size_t j;

				for (j = 0; j + 6u <= cells[i].len; j++)
					if (!memcmp(cells[i].value + j, "s3cret", 6u))
						plain = 1;
			}
		CHECK(!plain, "the password itself was kept");
	}
	CHECK(said("ask login network password login:alice wrong",
	           "ok refuse wrong%20password 1111111111111111111111111111111111111111111111111111111111111111\n")
	              && told == 2 && !last.admit && !strcmp(last.why, "wrong password"),
	      "a wrong password was not refused, said why");
	CHECK(said("ask login printers password login:alice s3cret%20pw",
	           "ok refuse no%20login%20for%20that%20principal 1111111111111111111111111111111111111111111111111111111111111111\n"),
	      "a login for one audience admitted to another");
	CHECK(said("set login network login:carol", "ok\n")
	              && said("ask login network password login:carol x",
	                      "ok refuse no%20password%20is%20kept%20here%20for%20that%20principal "
	                      "1111111111111111111111111111111111111111111111111111111111111111\n"),
	      "a login with no password was not refused as such");

	/* A FULLY INTEGRATED USER, by the capability graph. */
	(void)snprintf(line, sizeof(line), "ask login network key %s", dev_hex);
	(void)snprintf(want, sizeof(want), "ok refuse no%%20login%%20for%%20that%%20principal %s\n", self_hex);
	CHECK(said(line, want), "a key holding nothing was admitted");
	device_granted = 1;
	(void)snprintf(want, sizeof(want), "ok admit fuzznet:%s chain %s -\n", person_hex, self_hex);
	CHECK(said(line, want) && !strcmp(last.source, "chain"),
	      "a device holding the audience's login capability was not admitted as its person, by the chain");
	(void)snprintf(line, sizeof(line), "set login network fuzznet:%s vlan=10", person_hex);
	CHECK(said(line, "ok\n"), "a kept row for a fuzznet person was refused");
	(void)snprintf(line, sizeof(line), "ask login network key %s", dev_hex);
	(void)snprintf(want, sizeof(want), "ok admit fuzznet:%s chain %s vlan=10\n", person_hex, self_hex);
	CHECK(said(line, want), "a chained login did not take its kept row's attributes");
	/* IN BY THE KEY AND ASKING AGAIN, sec 1838: as that person and no other,
	 * and told to no log. */
	{
		const int said_so = told;
		char person_is[96];

		(void)snprintf(person_is, sizeof(person_is), "fuzznet:%s", person_hex);
		CHECK(fzn_node_auth_key_stands(&auth, "network", device, person_is)
		              && !fzn_node_auth_key_stands(&auth, "network", device, "login:alice")
		              && !fzn_node_auth_key_stands(&auth, "printers", device, person_is) && told == said_so,
		      "a key let in stands as somebody else, elsewhere, or is told again");
		/* ITS OWNER REVOKED IT: their login stands, and it is theirs no more. */
		device_lost = 1;
		device_granted = 0;
		CHECK(fzn_node_auth_stands(&auth, "network", person_is)
		              && !fzn_node_auth_key_stands(&auth, "network", device, person_is),
		      "a device its owner revoked stands by the owner's login");
		device_lost = 0;
	}
	/* NOBODY'S NOW, sec 2223 -- marked lost here, or taken back by its
	 * person's others -- while a grant to its own key still stands. */
	device_nobody = 1;
	(void)snprintf(want, sizeof(want), "ok refuse that%%20key%%20is%%20nobody's%%20now %s\n", self_hex);
	CHECK(said(line, want), "a key that is nobody's now was let in by the grant to it");
	device_nobody = 0;
	/* NOT HEARD YET, sec 2331: no key is let in, however it is granted, and a password is as
	 * ever; asked again once it has heard. */
	not_heard = 1;
	auth.unheard = unheard;
	CHECK(said(line, "ok refuse this%20device%20has%20not%20heard%20yet%20which%20devices%20were%20taken%20back:%20"
	                 "turn%20another%20of%20yours%20on%2c%20or%20wait "
	                 "1111111111111111111111111111111111111111111111111111111111111111\n"),
	      "a key was decided about before this host had heard which were taken back");
	CHECK(said("ask login network password login:alice wrong",
	           "ok refuse wrong%20password 1111111111111111111111111111111111111111111111111111111111111111\n"),
	      "a password waits for what is heard of devices");
	not_heard = 0;
	(void)snprintf(want, sizeof(want), "ok admit fuzznet:%s kept %s vlan=10\n", person_hex, self_hex);
	CHECK(said(line, want), "a key is refused still, this host having heard");
	/* REVOKED, the chain no longer verifies: the kept row still admits,
	 * said as kept; without it, nothing would. */
	device_granted = 0;
	(void)snprintf(want, sizeof(want), "ok admit fuzznet:%s kept %s vlan=10\n", person_hex, self_hex);
	CHECK(said(line, want), "a kept row for a person did not admit their device without a chain");
	(void)snprintf(line, sizeof(line), "remove login network fuzznet:%s", person_hex);
	CHECK(said(line, "ok\n"), "a kept row was not removed");
	(void)snprintf(line, sizeof(line), "ask login network key %s", dev_hex);
	(void)snprintf(want, sizeof(want), "ok refuse no%%20login%%20for%%20that%%20principal %s\n", self_hex);
	CHECK(said(line, want), "a device revoked and unkept was admitted");
	(void)snprintf(line, sizeof(line), "ask login network key %s", stranger_hex);
	CHECK(said(line, want), "a stranger's key was admitted");

	/* THE OUTSIDE SEAM: asked only for a principal kept nowhere. */
	auth.outside = outside;
	outside_asked = 0;
	CHECK(said("ask login network password radius:corp/bob hunter",
	           "ok admit radius:corp/bob outside 1111111111111111111111111111111111111111111111111111111111111111 vlan=30\n")
	              && outside_asked == 1,
	      "an outside authority's principal was not answered by it");
	CHECK(said("ask login network password radius:corp/bob nope",
	           "ok refuse the%20outside%20authority%20refused 1111111111111111111111111111111111111111111111111111111111111111\n"),
	      "an outside refusal was not carried");
	CHECK(said("ask login network password login:alice wrong",
	           "ok refuse wrong%20password 1111111111111111111111111111111111111111111111111111111111111111\n")
	              && outside_asked == 2,
	      "a kept login was handed to the outside authority");
	/* A LOGIN THIS ESTATE TOOK AWAY is nobody else's to admit. */
	outside_asked = 0;
	CHECK(said("ask login network password login:gone x",
	           "ok refuse no%20login%20for%20that%20principal 1111111111111111111111111111111111111111111111111111111111111111\n")
	              && !outside_asked,
	      "a login of this estate's own kind was asked of the outside authority");
	auth.outside = NULL;

	/* LISTED by principal, and withdrawn. */
	CHECK(said("list login network", "ok 0 2 0 login:alice,zone=guest%20vlan=20 login:carol,-\n"),
	      "the logins were not listed by principal");
	CHECK(said("list login network 1", "ok 1 1 0 login:carol,-\n"), "a list from 1 was wrong");
	/* STANDING STILL, for somebody let in by it before, sec 1835. */
	CHECK(fzn_node_auth_stands(&auth, "network", "login:alice")
	              && !fzn_node_auth_stands(&auth, "printers", "login:alice")
	              && !fzn_node_auth_stands(&auth, "network", "login:alic"),
	      "a login does not stand, or stands where it was not given");
	CHECK(said("remove login network login:alice", "ok\n") && !fzn_node_auth_stands(&auth, "network", "login:alice"),
	      "a login taken away stands");
	CHECK(said("set login network login:alice zone=guest vlan=20", "ok\n"), "a login was not given again");
	CHECK(said("remove login network login:alice", "ok\n")
	              && said("ask login network password login:alice s3cret%20pw",
	                      "ok refuse no%20login%20for%20that%20principal "
	                      "1111111111111111111111111111111111111111111111111111111111111111\n"),
	      "a removed login still admitted");
	/* A MARK FOR EACH PASSWORD, sec 1838, the same word set again included. */
	{
		char a[FZN_AUTH_MARK_LEN + 1u], b[FZN_AUTH_MARK_LEN + 1u], c[FZN_AUTH_MARK_LEN + 1u];

		CHECK(said("set login network login:mark", "ok\n"), "a login was not kept");
		fzn_node_auth_password_mark(&auth, "login:mark", a);
		CHECK(said("set login-password login:mark horse", "ok\n"), "a password was not set");
		fzn_node_auth_password_mark(&auth, "login:mark", b);
		CHECK(!a[0] && strlen(b) == FZN_AUTH_MARK_LEN, "a password set leaves no mark, or one was there before any");
		CHECK(said("get login-password login:mark", "ok short\n") && b[0] == 's', "a short password is not said to be");
		CHECK(said("set login-password login:mark a-long-horse-battery", "ok\n") && said("get login-password login:mark", "ok kept\n"),
		      "a password a door takes is not said to be");
		auth.by_grant = 1;
		CHECK(said("set login-password login:mark a-long-horse-battery", "ok\n") && said("get login-password login:mark", "ok managed\n"),
		      "one set by somebody let manage logins is not said to be");
		auth.by_grant = 0;
		CHECK(said("get login-password login:nobody", "ok none\n") && said("get login-password", "malformed get login-password PRINCIPAL\n"),
		      "one who has none is said to have one");
		CHECK(said("remove login-password login:mark", "ok\n") && said("get login-password login:mark", "ok none\n"),
		      "a password was not removed");
		fzn_node_auth_password_mark(&auth, "login:mark", c);
		CHECK(strcmp(b, c) != 0 && c[0], "a password removed leaves its mark");
		CHECK(said("remove login network login:mark", "ok\n"), "a login was not removed");
		fzn_node_auth_password_mark(&auth, "login:mark", c);
		CHECK(!c[0], "the mark outlives the last login");
	}
	CHECK(said("remove login-password login:alice", "ok\n"), "a password was not removed");

	/* OUT OF SHAPE, and not this module's. */
	CHECK(said("set login network alice", "malformed set login AUDIENCE PRINCIPAL [ATTRIBUTES]\n"),
	      "a principal without a source was kept");
	CHECK(said("set login Network login:x", "malformed set login AUDIENCE PRINCIPAL [ATTRIBUTES]\n"),
	      "an audience out of shape was kept");
	CHECK(say(FZN_ORIGIN_SAME_USER, "ask login network token login:x y", reply, sizeof(reply))
	              && !strncmp(reply, "malformed ask login AUDIENCE password ", 38u),
	      "an unknown method was answered");
	CHECK(say(FZN_ORIGIN_SAME_USER, "list setting", reply, sizeof(reply)) == 0
	              && say(FZN_ORIGIN_SAME_USER, "get login network", reply, sizeof(reply)) == 0,
	      "a line not this module's was answered");
	CHECK(say(FZN_ORIGIN_REMOTE, "ask login network password login:carol x", reply, sizeof(reply))
	              && !strncmp(reply, "denied", 6u),
	      "a remote caller was answered");

	/* STAGE 2, THE RELAY. */
	memset(host_a, 0xaa, 32);
	memset(host_b, 0xbb, 32);
	memset(host_c, 0xcc, 32);
	memset(host_d, 0xdd, 32);
	other = auth;
	other.decided = NULL;
	auth.here = here;
	auth.relay = relay;
	auth.group_hosts = group_hosts;
	auth.answer_capability = answer_capability;
	auth.now_ms = now_ms;
	auth.heard_ms = &heard;
	{
		char ha[65], hb[65], hc[65];

		hex(ha, host_a);
		hex(hb, host_b);
		hex(hc, host_c);
		CHECK(said("set login network login:dave", "ok\n") && said("set login-password login:dave pw", "ok\n"),
		      "fixture: dave");
		(void)snprintf(decide_value, sizeof(decide_value), "%s", ha);
		(void)snprintf(want, sizeof(want), "ok admit login:dave kept %s -\n", ha);
		relayed = 0;
		CHECK(said("ask login network password login:dave pw", want) && relayed == 1 && heard == clock_ms,
		      "a relayed question was not answered by the host named, through the line forms");
		(void)snprintf(want, sizeof(want), "ok refuse wrong%%20password %s\n", ha);
		CHECK(said("ask login network password login:dave nope", want), "a decider's refusal was not carried");
		/* K OF N: two of A, B and C; C may not answer, so it is not heard. */
		(void)snprintf(decide_value, sizeof(decide_value), "%s %s %s k=2", hc, ha, hb);
		/* B FIRST: the order is the principal's, not the list's (sec 1750). */
		(void)snprintf(want, sizeof(want), "ok admit login:dave kept %s -\n", hb);
		relayed = 0;
		CHECK(said("ask login network password login:dave pw", want) && relayed == 2 && !c_asked,
		      "a password was sent to a host that may not answer, or two of three admitting, past one that may not answer, did not admit");
		/* STEPPED, sec 2050: the same two asked, one at a time, and the same answer. */
		{
			int steps = 0;

			relayed = 0;
			CHECK(stepped("ask login network password login:dave pw", want, &steps) && relayed == 2 && steps == 2
			              && !c_asked,
			      "a decision stepped asked other hosts than the one waited for, or answered otherwise");
			/* A DECIDER SILENT is the next one's turn, as it is waited for. */
			silent_b = 1;
			(void)snprintf(want, sizeof(want), "ok refuse the%%20host%%20may%%20not%%20answer%%20for%%20network %s\n",
			               hc);
			CHECK(stepped("ask login network password login:dave pw", want, &steps) && steps == 2,
			      "a decider that did not answer, stepped, was heard toward k");
			silent_b = 0;
			{
				static const char BAD[] = "network token login:x y";
				fzn_node_auth_deciding_t *d = fzn_node_auth_ask_begin(&auth, (const uint8_t *)BAD, sizeof(BAD) - 1u);
				const fzn_node_auth_question_t *q = NULL;
				uint8_t host[32];
				char bad_reply[512];

				CHECK(d && !fzn_node_auth_ask_next(d, host, &q) && fzn_node_auth_ask_said(d, bad_reply, sizeof(bad_reply))
				              && !strncmp(bad_reply, "malformed ask login AUDIENCE password ", 38u),
				      "a question out of shape, stepped, was asked of a host or not refused as `ask login` is");
				fzn_node_auth_ask_end(d);
			}
			(void)snprintf(want, sizeof(want), "ok admit login:dave kept %s -\n", hb);
		}
		silent_b = 1;
		(void)snprintf(want, sizeof(want), "ok refuse the%%20host%%20may%%20not%%20answer%%20for%%20network %s\n", hc);
		CHECK(said("ask login network password login:dave pw", want),
		      "a host without the answer capability was heard toward k");
		silent_b = 0;
		/* THIS HOST AMONG THEM decides itself. */
		(void)snprintf(decide_value, sizeof(decide_value), "%s %s k=2", self_hex, ha);
		relayed = 0;
		(void)snprintf(want, sizeof(want), "ok admit login:dave kept %s -\n", self_hex);
		CHECK(said("ask login network password login:dave pw", want) && relayed == 1,
		      "this host named among the deciders did not decide itself");
		/* ONE HOST IS ONE VOICE. */
		(void)snprintf(decide_value, sizeof(decide_value), "%s %s k=2", ha, ha);
		(void)snprintf(want, sizeof(want), "ok refuse auth/decide%%20is%%20out%%20of%%20shape %s\n", self_hex);
		CHECK(said("ask login network password login:dave pw", want), "one host named twice made two of two");
		/* ITS OWN ANSWER is not its deciders': with A away, the bound runs
		 * from when both answered, however often it is asked. */
		(void)snprintf(decide_value, sizeof(decide_value), "%s %s k=2", self_hex, ha);
		silent_a = 1;
		{
			uint64_t was = heard;

			clock_ms += 1000u;
			(void)snprintf(want, sizeof(want), "ok admit login:dave kept %s -\n", self_hex);
			CHECK(said("ask login network password login:dave pw", want) && heard == was,
			      "this host's own answer moved the offline bound");
		}
		silent_a = 0;
		/* A REFUSAL STANDS over this host's own copy, which would admit. */
		{
			char hd[65];

			hex(hd, host_d);
			(void)snprintf(decide_value, sizeof(decide_value), "%s %s k=2", ha, hd);
			a_refuses = 1;
			(void)snprintf(want, sizeof(want), "ok refuse withdrawn %s\n", ha);
			CHECK(said("ask login network password login:dave pw", want), "a decider's refusal was not heard");
			(void)snprintf(decide_value, sizeof(decide_value), "%s %s %s k=2", ha, hd, hb);
			silent_b = 1;
			CHECK(said("ask login network password login:dave pw", want),
			      "a decider's refusal was overruled by this host's own copy");
			a_refuses = silent_b = 0;
		}
		/* K VOICES FOR ONE ANSWER, sec 2223: a decider in somebody else's
		 * hands says who was let in, or with what, alone and is not heard. */
		for (a_lies = 1; a_lies <= 2; a_lies++) {
			(void)snprintf(decide_value, sizeof(decide_value), "%s %s k=2", ha, hb);
			(void)snprintf(want, sizeof(want), "ok refuse the%%20deciders%%20do%%20not%%20agree %s\n", self_hex);
			CHECK(said("ask login network password login:dave pw", want),
			      a_lies == 1 ? "one decider of two named somebody else, and the two were counted together"
			                  : "one decider of two gave other attributes, and the two were counted together");
			(void)snprintf(decide_value, sizeof(decide_value), "%s %s %s k=2", ha, hb, self_hex);
			CHECK(say(FZN_ORIGIN_SAME_USER, "ask login network password login:dave pw", reply, sizeof(reply))
			              && !strncmp(reply, "ok admit login:dave kept ", 25u) && strstr(reply, " -\n"),
			      "two deciders of three that agree were not heard past the one that does not");
		}
		a_lies = 0;
		/* BY A GROUP'S HOSTS, this one first. */
		(void)snprintf(decide_value, sizeof(decide_value), "group=deciders k=2");
		group_n = 3u;
		relayed = 0;
		(void)snprintf(want, sizeof(want), "ok admit login:dave kept %s -\n", self_hex);
		CHECK(said("ask login network password login:dave pw", want) && relayed == 1,
		      "a group's hosts did not decide");
		group_n = 1u;
		(void)snprintf(want, sizeof(want),
		               "ok refuse auth/decide%%20names%%201%%20deciders%%20and%%20needs%%202 %s\n", self_hex);
		CHECK(said("ask login network password login:dave pw", want), "a group short of k was asked as though whole");
		group_n = 0;
		/* THE OFFLINE BOUND: none answers; heard within a day, decided here. */
		(void)snprintf(decide_value, sizeof(decide_value), "%s %s", ha, hb);
		silent_a = silent_b = 1;
		clock_ms += 3600u * 1000u;
		(void)snprintf(want, sizeof(want), "ok admit login:dave kept %s -\n", self_hex);
		CHECK(said("ask login network password login:dave pw", want),
		      "within the offline bound, this host's own copy did not decide");
		clock_ms += 86400u * 1000u;
		(void)snprintf(want, sizeof(want),
		               "ok refuse too%%20few%%20deciders%%20answered%%20(0%%20of%%202%%2c%%201%%20needed) %s\n", self_hex);
		CHECK(said("ask login network password login:dave pw", want), "past the offline bound, a login was admitted");
		CHECK(said("set login-password login:x y", "ok\n") && put(NULL, "auth/offline", 12u, 1, (const uint8_t *)"0s", 2u) == NULL,
		      "fixture: offline 0s");
		heard = clock_ms;
		CHECK(said("ask login network password login:dave pw", want), "an offline bound of 0s still decided here");
		silent_a = silent_b = 0;
		(void)snprintf(decide_value, sizeof(decide_value), "nonsense");
		(void)snprintf(want, sizeof(want), "ok refuse auth/decide%%20is%%20out%%20of%%20shape %s\n", self_hex);
		CHECK(said("ask login network password login:dave pw", want), "an auth/decide out of shape was read as local");
		(void)snprintf(decide_value, sizeof(decide_value), "%s k=2", ha);
		CHECK(said("ask login network password login:dave pw", want), "a k past the hosts' count was taken");
		decide_value[0] = '\0';
	}
	/* ALWAYS SEALED, sec 1752: kept nowhere else, and shown by no verb. */
	{
		char key[80];
		uint8_t value[300];
		size_t len = 0;
		int n = sealed_n;

		CHECK(said("set login network login:frank", "ok\n") && said("set login-password login:frank fr4nk", "ok\n")
		              && sealed_n == n + 1 && sealed_cells[n].len <= 76u,
		      "a password was not sealed, inside a sealed value");
		(void)snprintf(key, sizeof(key), "%s", sealed_cells[n].key);
		CHECK(!get(NULL, key, strlen(key), value, &len), "a password's verifier was left where every host reads it");
		CHECK(fzn_node_auth_secret_key((const uint8_t *)key, strlen(key))
		              && !fzn_node_auth_secret_key((const uint8_t *)"auth/login/network/0", 20u),
		      "a verifier's key was not a secret's, or a login's was");
		/* KEPT IN THE CLEAR FROM BEFORE, the next password clears it. */
		CHECK(put(NULL, key, strlen(key), 1, (const uint8_t *)"a2$old", 6u) == NULL
		              && said("set login-password login:frank fr4nk", "ok\n")
		              && !get(NULL, key, strlen(key), value, &len),
		      "a verifier kept in the clear outlived a new password");
		(void)snprintf(want, sizeof(want), "ok admit login:frank kept %s -\n", self_hex);
		CHECK(said("ask login network password login:frank fr4nk", want),
		      "an authority did not check a password sealed to it");
		seal_refuses = "a login's secrets are a root's or an admin's device's to set";
		CHECK(said("set login-password login:frank x",
		           "error a login's secrets are a root's or an admin's device's to set\n")
		              && said("ask login network password login:frank fr4nk", want),
		      "a password not sealed was said to be kept, or took the old one");
		seal_refuses = NULL;
	}
	/* A HOST THAT IS NO AUTHORITY, sec 1752: it asks one, and `local` has
	 * only itself to ask. */
	{
		char ha[65];

		hex(ha, host_a);
		authority_here = 0;
		memcpy(authority[0], host_a, 32);
		authorities_n = 1;
		auth.authorities = authorities;
		decide_value[0] = '\0';
		relayed = 0;
		authority_here = 1; /* the fixture's A reads the same cells */
		(void)snprintf(want, sizeof(want), "ok admit login:frank kept %s -\n", ha);
		CHECK(said("ask login network password login:frank fr4nk", want) && relayed == 1,
		      "a host that is no authority did not ask the one there is");
		CHECK(fzn_node_auth_relays(&auth, (const uint8_t *)"network password login:x y", 26u)
		              && !fzn_node_auth_relays(&auth, (const uint8_t *)"network certificate ab", 22u),
		      "a password's question was not seen to be asked elsewhere, or a certificate's was");
		authority_here = 0;
		(void)snprintf(decide_value, sizeof(decide_value), "local");
		(void)snprintf(want, sizeof(want),
		               "ok refuse no%%20password%%20is%%20kept%%20here%%20for%%20that%%20principal %s\n", self_hex);
		CHECK(said("ask login network password login:frank fr4nk", want),
		      "a host that is no authority read a password");
		/* ITS BOX ON ITS WAY, sec 1756: this authority asks the other, and
		 * nothing is counted; told to decide itself, it says why not. */
		{
			static fzn_node_auth_guess_t counts[4096];
			int i;

			auth.elsewhere = elsewhere;
			auth.guesses = counts;
			auth.n_guesses = 4096u;
			on_its_way = 1;
			memcpy(authority[0], self, 32);
			(void)snprintf(want, sizeof(want),
			               "ok refuse the%%20password%%20has%%20not%%20reached%%20this%%20host%%20yet %s\n", self_hex);
			for (i = 0; i < 12; i++)
				CHECK(said("ask login network password login:frank fr4nk", want),
				      "an authority not sealed a password yet checked one, or counted a guess");
			decide_value[0] = '\0';
			self_lacks = 1;
			authority_here = 1;
			(void)snprintf(want, sizeof(want), "ok admit login:frank kept %s -\n", ha);
			CHECK(said("ask login network password login:frank fr4nk", want),
			      "an authority not sealed a password yet did not ask the one that was");
			/* AND ASKED ABOUT ELSEWHERE: A cannot say yet, so B is asked. */
			self_lacks = 0;
			(void)snprintf(decide_value, sizeof(decide_value), "%s %s", ha, hb_hex());
			unsealed_at_a = 1;
			(void)snprintf(want, sizeof(want), "ok admit login:frank kept %s -\n", hb_hex());
			CHECK(said("ask login network password login:frank fr4nk", want),
			      "an authority not sealed a password yet ended the question");
			/* THE SAME of one that has yet to hear which devices were taken back, sec 2331. */
			unsealed_at_a = 2;
			CHECK(said("ask login network password login:frank fr4nk", want),
			      "a decider that has just joined ended the question");
			unsealed_at_a = 1;
			/* NOR IS IT A REFUSAL where both must agree. */
			CHECK(put(NULL, "auth/offline", 12u, 1, (const uint8_t *)"0s", 2u) == NULL, "fixture: never offline");
			(void)snprintf(decide_value, sizeof(decide_value), "%s %s k=2", ha, hb_hex());
			(void)snprintf(want, sizeof(want),
			               "ok refuse too%%20few%%20deciders%%20answered%%20(1%%20of%%202%%2c%%202%%20needed) %s\n",
			               self_hex);
			CHECK(said("ask login network password login:frank fr4nk", want),
			      "an authority not sealed a password yet was heard as refusing it");
			unsealed_at_a = 2;
			CHECK(said("ask login network password login:frank fr4nk", want),
			      "a decider that has just joined was heard as refusing");
			unsealed_at_a = 0;
			on_its_way = 0;
			auth.elsewhere = NULL;
			auth.guesses = NULL;
			authority_here = 0;
			memcpy(authority[0], host_a, 32);
		}
		/* NO AUTHORITY ANSWERS: said so, for a made-up name too. */
		decide_value[0] = '\0';
		silent_a = 1;
		heard = clock_ms;
		CHECK(put(NULL, "auth/offline", 12u, 0, NULL, 0) == NULL, "fixture: a day offline");
		(void)snprintf(want, sizeof(want),
		               "ok refuse too%%20few%%20deciders%%20answered%%20(0%%20of%%201%%2c%%201%%20needed) %s\n", self_hex);
		CHECK(said("ask login network password login:frank fr4nk", want)
		              && said("ask login network password login:zzz fr4nk", want),
		      "with no authority to be reached, a refusal blamed the password, or told a name");
		silent_a = 0;
		authority_here = 1;
		authorities_n = 0;
		memcpy(authority[0], self, 32);
		authorities_n = 1;
		relayed = 0;
		(void)snprintf(want, sizeof(want), "ok admit login:frank kept %s -\n", self_hex);
		CHECK(said("ask login network password login:frank fr4nk", want) && !relayed,
		      "an authority asked another");
		auth.authorities = NULL;
		/* TAKEN AWAY OVER A LOWER RANK'S WORD, a cell reads `-`. */
		CHECK(put(NULL, "auth/offline", 12u, 1, (const uint8_t *)"0s", 2u) == NULL, "fixture: never offline");
		{
			const int at = sealed_n - 1;
			const size_t was = sealed_cells[at].len;
			const uint8_t first = sealed_cells[at].value[0];

			sealed_cells[at].value[0] = '-';
			sealed_cells[at].len = 1;
			(void)snprintf(want, sizeof(want),
			               "ok refuse no%%20password%%20is%%20kept%%20here%%20for%%20that%%20principal %s\n",
			               self_hex);
			CHECK(said("ask login network password login:frank fr4nk", want),
			      "a password taken away was read as a verifier");
			sealed_cells[at].value[0] = first;
			sealed_cells[at].len = was;
		}
		CHECK(said("remove login-password login:frank", "ok\n")
		              && said("remove login-password login:nobody", "ok\n"),
		      "a password taken away, or one never set, was refused");
		(void)snprintf(want, sizeof(want),
		               "ok refuse no%%20password%%20is%%20kept%%20here%%20for%%20that%%20principal %s\n", self_hex);
		CHECK(said("ask login network password login:frank fr4nk", want), "a password taken away still let in");
	}

	/* WRONG PASSWORDS COUNTED: ten checked, then refused unchecked. */
	{
		static fzn_node_auth_guess_t guesses[4096];
		char wrong[200], wait1[200], wait60[200], right[200];
		int i;

		(void)snprintf(wrong, sizeof(wrong), "ok refuse wrong%%20password %s\n", self_hex);
		(void)snprintf(wait1, sizeof(wait1),
		               "ok refuse too%%20many%%20wrong%%20passwords%%2c%%20ask%%20again%%20in%%201%%20s %s\n", self_hex);
		(void)snprintf(wait60, sizeof(wait60),
		               "ok refuse too%%20many%%20wrong%%20passwords%%2c%%20ask%%20again%%20in%%2060%%20s %s\n", self_hex);
		(void)snprintf(right, sizeof(right), "ok admit login:gina kept %s -\n", self_hex);
		auth.guesses = guesses;
		auth.n_guesses = 4096u;
		CHECK(said("set login network login:gina", "ok\n") && said("set login-password login:gina pw", "ok\n")
		              && said("set login network login:hal", "ok\n") && said("set login-password login:hal pw", "ok\n"),
		      "fixture: gina and hal");
		for (i = 0; i < 10; i++)
			CHECK(said("ask login network password login:gina no", wrong), "a wrong password was not checked");
		hashed = 0;
		CHECK(said("ask login network password login:gina no", wait1)
		              && said("ask login network password login:gina pw", wait1) && !hashed,
		      "an eleventh password was checked at once");
		(void)snprintf(want, sizeof(want), "ok admit login:hal kept %s -\n", self_hex);
		CHECK(said("ask login network password login:hal pw", want), "one principal's guesser kept another out");
		clock_ms += 1000u;
		CHECK(said("ask login network password login:gina pw", right), "the right password after the wait was refused");
		/* TWO, since the first is let through by the wait just served. */
		CHECK(said("ask login network password login:gina no", wrong)
		              && said("ask login network password login:gina no", wrong),
		      "a right password did not start the count again");
		for (i = 0; i < 40; i++) {
			clock_ms += 61000u;
			(void)say(FZN_ORIGIN_SAME_USER, "ask login network password login:gina no", reply, sizeof(reply));
		}
		CHECK(said("ask login network password login:gina pw", wait60), "the wait grew past a minute, or did not reach it");
		/* EACH ADDRESS ITS OWN WAIT, sec 1841: one guesses until it waits a minute,
		 * and the person comes in from another, here and asked through a host. */
		{
			static const uint8_t ONE[32] = { 1 }, TWO[32] = { 2 }, DOOR[32] = { 3 };
			fzn_node_auth_question_t q;
			fzn_node_auth_verdict_t v;
			uint8_t wire[FZN_AUTH_WIRE_MAX], back[FZN_AUTH_WIRE_MAX];
			size_t n, through;

			memset(&q, 0, sizeof(q));
			q.audience = "network";
			q.principal = "login:hal";
			q.method = "password";
			q.credential_len = 2u;
			q.asker = DOOR;
			for (through = 0; through < 2u; through++) {
				for (i = 0; i < 30; i++) {
					q.credential = (const uint8_t *)"no";
					q.guesser = ONE;
					n = fzn_node_auth_question_write(&q, wire, sizeof(wire));
					if (through)
						(void)fzn_node_auth_answer(&auth, DOOR, wire, n, back, sizeof(back));
					else
						(void)fzn_node_auth_decide_here(&auth, &q, &v);
				}
				q.credential = (const uint8_t *)"pw";
				CHECK(fzn_node_auth_decide_here(&auth, &q, &v) && (through || !v.admit), "a guesser was not made to wait");
				q.guesser = TWO;
				n = fzn_node_auth_question_write(&q, wire, sizeof(wire));
				CHECK(through ? (n = fzn_node_auth_answer(&auth, DOOR, wire, n, back, sizeof(back))) != 0
				                        && fzn_node_auth_verdict_read(back, n, &v) && v.admit
				              : fzn_node_auth_decide_here(&auth, &q, &v) && v.admit,
				      "a stranger's guesses kept the person out at another address");
			}
		}
		CHECK(said("set login-password login:gina pw", "ok\n") && said("ask login network password login:gina pw", right),
		      "a password set anew did not start the count again");
		auth.guesses = NULL;
	}

	/* A FLOOD STOPS ONE HOST's LOGINS, sec 1750, and tells no name. */
	{
		static fzn_node_auth_guess_t guesses[4096], theirs[4096];
		static fzn_node_auth_asker_t askers[64], their_askers[8];
		static const char ANSWER[] = "network password login:ivy pw";
		static const uint8_t secret[FZN_AUTH_GUESS_KEY] = { 7 };
		char ha[65], hb[65], got[300], by_a[200], busy[200], decider[3][65];
		int i, admitted, spread = 0;
		size_t n;

		hex(ha, host_a);
		hex(hb, host_b);
		auth.guesses = guesses;
		auth.n_guesses = 4096u;
		auth.guess_key = secret;
		auth.guessed = guessed;
		CHECK(said("set login network login:ivy", "ok\n") && said("set login-password login:ivy pw", "ok\n")
		              && said("set login network login:jo", "ok\n"),
		      "fixture: ivy with a password and jo with none");
		/* A MADE-UP NAME COSTS A CHECK, and waits after ten, as a real one. */
		hashed = hashed_nobody = 0;
		(void)snprintf(want, sizeof(want), "ok refuse no%%20login%%20for%%20that%%20principal %s\n", self_hex);
		for (i = 0; i < 10; i++)
			CHECK(said("ask login network password login:nobody x", want), "a made-up name was not refused as one");
		CHECK(hashed == 10 && hashed_nobody == 10, "a made-up name was refused sooner than a real one");
		(void)snprintf(want, sizeof(want),
		               "ok refuse too%%20many%%20wrong%%20passwords%%2c%%20ask%%20again%%20in%%201%%20s %s\n", self_hex);
		CHECK(said("ask login network password login:nobody x", want) && hashed == 10,
		      "only a real name was made to wait, which tells the two apart");
		(void)snprintf(want, sizeof(want),
		               "ok refuse no%%20password%%20is%%20kept%%20here%%20for%%20that%%20principal %s\n", self_hex);
		CHECK(said("ask login network password login:jo x", want) && hashed == 11,
		      "a name with no password was refused sooner than one with");
		/* GUESSED AT THROUGH ONE HOST, let in through another. */
		for (i = 0; i < 10; i++)
			(void)answer_to(&auth, host_a, "network password login:ivy no", got, sizeof(got));
		n = answer_to(&auth, host_a, ANSWER, got, sizeof(got));
		CHECK(n && strstr(got, "too+many"), "a guesser's host was not made to wait");
		n = answer_to(&auth, host_b, ANSWER, got, sizeof(got));
		CHECK(n && !strncmp(got, "ok admit login:ivy ", 19u), "guessing through one host kept the person out at another");
		auth.askers = askers;
		auth.n_askers = 64u;
		/* LOCKED HERE after two hundred in an hour through eight hosts, told
		 * of at fifty, and a made-up name just the same. */
		{
			static const char *const WHO[2] = { "ivy", "nobody2" };
			int who, host, told50 = 0;
			char no[80];

			for (who = 1; who >= 0; who--) {
				clock_ms += 3601000u;
				guessed_wrong = guessed_locked = 0;
				(void)snprintf(no, sizeof(no), "network password login:%s no", WHO[who]);
				for (i = 0; i < 200; i++) {
					uint8_t from[32];

					host = i % 8;
					memset(from, 0x10 + host, sizeof(from));
					if (i >= 80 && !host)
						clock_ms += 61000u;
					(void)answer_to(&auth, from, no, got, sizeof(got));
					told50 += guessed_wrong == 50u && !guessed_locked;
				}
				(void)snprintf(no, sizeof(no), "network password login:%s pw", WHO[who]);
				n = answer_to(&auth, host_b, no, got, sizeof(got));
				CHECK(n && !strncmp(got, "ok refuse locked+after+200", 26u),
				      "two hundred wrong passwords through eight hosts locked nobody out");
				CHECK(who ? !guessed_wrong : told50 && guessed_wrong == 200u && guessed_locked == FZN_AUTH_LOCK_S,
				      "a person guessed at was told of to nobody, or a made-up name was");
			}
			clock_ms += FZN_AUTH_LOCK_S * 1000u;
			n = answer_to(&auth, host_b, ANSWER, got, sizeof(got));
			CHECK(n && !strncmp(got, "ok admit", 8u), "a lock did not end");
			/* ONE HOST ALONE locks nobody, however long it guesses. */
			for (i = 0; i < 400; i++) {
				clock_ms += 30000u;
				(void)answer_to(&auth, host_a, "network password login:ivy no", got, sizeof(got));
			}
			n = answer_to(&auth, host_b, ANSWER, got, sizeof(got));
			CHECK(n && !strncmp(got, "ok admit", 8u), "a device with an old password, at one host, locked the person out");
			/* LIFTED by a new password. */
			for (i = 0; i < 200; i++) {
				uint8_t from[32];

				memset(from, 0x30 + i % 25, sizeof(from));
				(void)answer_to(&auth, from, "network password login:ivy no", got, sizeof(got));
			}
			n = answer_to(&auth, host_b, ANSWER, got, sizeof(got));
			CHECK(n && !strncmp(got, "ok refuse locked", 16u), "fixture: ivy locked again");
			/* SET ELSEWHERE AND CARRIED HERE: this host's verb never ran. */
			auth.guesses = NULL;
			CHECK(said("set login-password login:ivy pw", "ok\n"), "fixture: ivy's password, another host's write");
			auth.guesses = guesses;
			n = answer_to(&auth, host_b, ANSWER, got, sizeof(got));
			CHECK(n && !strncmp(got, "ok admit", 8u), "a new password carried here left the person locked out");
		}
		CHECK(said("set login-password login:ivy pw", "ok\n"), "fixture: ivy's password again");
		n = answer_to(&auth, host_a, ANSWER, got, sizeof(got));
		CHECK(n && !strncmp(got, "ok admit", 8u), "a new password left another host's guesses counted, or the lock");
		/* EACH HOST ITS SHARE: A asks without end, B once. */
		check_ms = 100u;
		clock_ms += 60000u;
		for (i = admitted = 0; i < 40; i++) {
			n = answer_to(&auth, host_a, ANSWER, got, sizeof(got));
			admitted += n && !strncmp(got, "ok admit", 8u);
		}
		(void)snprintf(busy, sizeof(busy), "ok busy 1 %s\n", self_hex);
		CHECK(admitted >= 10 && admitted <= 20 && !strcmp(got, busy),
		      "a host asking without end was never told busy, or at once");
		n = answer_to(&auth, host_b, ANSWER, got, sizeof(got));
		CHECK(n && !strncmp(got, "ok admit", 8u), "one host's flood kept another's login out");
		/* HALF A SHARE while two ask: in ten seconds two seconds' checks. */
		for (i = admitted = 0; i < 1000; i++) {
			const uint64_t was = clock_ms;

			n = answer_to(&auth, i % 2 ? host_a : host_b, ANSWER, got, sizeof(got));
			admitted += n && i % 2 && !strncmp(got, "ok admit", 8u);
			if (clock_ms == was)
				clock_ms += 10u;
		}
		CHECK(admitted > 5 && admitted < 60, "two hosts did not share the loop's time");
		CHECK(fzn_node_auth_answer(&auth, host_a, (const uint8_t *)"network key ", 12u, (uint8_t *)got,
		                           sizeof(got))
		              == 0,
		      "a question out of shape was answered");
		/* A BUSY DECIDER: the next is asked; with none, `busy` and never this
		 * host's own copy, which would admit. */
		auth.askers = NULL;
		other.askers = their_askers;
		other.n_askers = 8u;
		other.guesses = theirs;
		other.n_guesses = 4096u;
		other.now_ms = now_ms;
		(void)snprintf(decide_value, sizeof(decide_value), "%s", ha);
		heard = clock_ms;
		(void)snprintf(by_a, sizeof(by_a), "ok admit login:ivy kept %s -\n", ha);
		CHECK(said("ask login network password login:ivy pw", by_a), "fixture: A decides");
		for (i = 0; i < 40; i++)
			(void)say(FZN_ORIGIN_SAME_USER, "ask login network password login:ivy pw", reply, sizeof(reply));
		(void)snprintf(busy, sizeof(busy), "ok busy 1 %s\n", ha);
		CHECK(!strcmp(reply, busy), "a busy decider's login was decided from this host's own copy, or refused");
		/* WHO WAITS HERE costs the decider nothing. */
		check_ms = 0;
		clock_ms += 60000u;
		for (i = 0; i < 10; i++)
			(void)say(FZN_ORIGIN_SAME_USER, "ask login network password login:ivy no", reply, sizeof(reply));
		relayed = 0;
		(void)say(FZN_ORIGIN_SAME_USER, "ask login network password login:ivy no", reply, sizeof(reply));
		CHECK(!relayed && strstr(reply, "too%20many"), "a guesser's eleventh question still cost the decider a call");
		/* PEOPLE SPREAD OVER THE DECIDERS, each always at the same one,
		 * however the list is written. */
		other.askers = NULL;
		other.guesses = NULL;
		for (i = 0; i < 24; i++) {
			char asked[120];
			int pass;

			(void)snprintf(asked, sizeof(asked), "set login network login:n%d", i);
			(void)said(asked, "ok\n");
			(void)snprintf(asked, sizeof(asked), "ask login network password login:n%d x", i);
			for (pass = 0; pass < 2; pass++) {
				(void)snprintf(decide_value, sizeof(decide_value), "%s %s k=2", pass ? ha : hb, pass ? hb : ha);
				(void)say(FZN_ORIGIN_SAME_USER, asked, reply, sizeof(reply));
				(void)snprintf(decider[pass], sizeof(decider[pass]), "%.64s",
				               strlen(reply) > 65u ? reply + strlen(reply) - 65u : "");
			}
			CHECK(!strcmp(decider[0], decider[1]), "the list's order chose who decides, not the person");
			spread += !strcmp(decider[0], ha);
			(void)snprintf(asked, sizeof(asked), "remove login network login:n%d", i);
			(void)said(asked, "ok\n");
		}
		CHECK(spread > 4 && spread < 20, "one decider was asked about nearly everybody");
		decide_value[0] = '\0';
		auth.guesses = NULL;
		auth.guessed = NULL;
	}

	/* A CHALLENGE ANSWERED, sec 1753: RFC 2759's, its password `clientPass`. */
#define RIGHT "82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df"
#define WRONG "82309ecd8d708b5ea08faa3981cd83544233114a3d85d6de"
#define ASKED "ask login network challenge login:kai mschap d02e4386bce91226 "
	{
		static const fzn_node_auth_form_t *const forms[] = { &fzn_challenge_mschap };
		char admit[300], anew[200], wrong[200], none[200], nobody[200], ha[65];
		int i, n;

		(void)snprintf(admit, sizeof(admit), "ok admit login:kai kept %s vlan=4 41c00c584bd2d91c4017a2a12fa59f3f\n",
		               self_hex);
		(void)snprintf(wrong, sizeof(wrong), "ok refuse wrong%%20password %s\n", self_hex);
		(void)snprintf(none, sizeof(none), "ok refuse network%%20takes%%20no%%20mschap%%20answer %s\n", self_hex);
		(void)snprintf(nobody, sizeof(nobody), "ok refuse no%%20login%%20for%%20that%%20principal %s\n", self_hex);
		(void)snprintf(anew, sizeof(anew),
		               "ok refuse their%%20password%%20was%%20set%%20before%%20it%%20could%%20be%%20used%%20so:%%20"
		               "set%%20it%%20again %s\n",
		               self_hex);
		auth.forms = forms;
		auth.n_forms = 1u;
		n = sealed_n;
		CHECK(said("set login network login:kai vlan=4", "ok\n")
		              && said("set login-password login:kai clientPass", "ok\n") && sealed_n == n + 1,
		      "a secret worth the password was made for an audience that takes no form");
		CHECK(said(ASKED RIGHT, none), "an audience that takes no form took an answer");
		CHECK(put(NULL, "auth/method/network", 19u, 1, (const uint8_t *)"mschap", 6u) == NULL && said(ASKED RIGHT, anew),
		      "a password set before was not said to need setting again");
		CHECK(said("set login-password login:kai clientPass", "ok\n") && sealed_n == n + 2 && said(ASKED RIGHT, admit),
		      "RFC 2759's answer did not let in, with its proof");
		CHECK(fzn_node_auth_secret_key((const uint8_t *)sealed_cells[n + 1].key, strlen(sealed_cells[n + 1].key))
		              && !strncmp(sealed_cells[n + 1].key, "auth/form/mschap/", 17u)
		              && fzn_node_auth_secret_wanted(&auth, "network", 7u, (const uint8_t *)sealed_cells[n + 1].key,
		                                             strlen(sealed_cells[n + 1].key))
		              && !fzn_node_auth_secret_wanted(&auth, "printers", 8u,
		                                              (const uint8_t *)sealed_cells[n + 1].key,
		                                              strlen(sealed_cells[n + 1].key)),
		      "a form's secret was shown, or wanted where no audience takes the form");
		CHECK(said(ASKED WRONG, wrong) && said("ask login network challenge login:zoe mschap d02e4386bce91226 " RIGHT, nobody),
		      "a wrong answer, or nobody's, was not refused as one");
		CHECK(said("ask login network challenge login:kai md5 d02e4386bce91226 " RIGHT,
		           (snprintf(want, sizeof(want), "ok refuse network%%20takes%%20no%%20md5%%20answer %s\n", self_hex), want))
		              && said("ask login network challenge login:kai mschap d02e " RIGHT, none)
		              && !strncmp(last.why, "network takes no", 16u),
		      "a form unknown, or a challenge cut short, was checked");
		CHECK(said("ask login network challenge login:kai mschap d02e4386bce9122 " RIGHT,
		           "malformed ask login AUDIENCE password PRINCIPAL PASSWORD, or ask login AUDIENCE challenge "
		           "PRINCIPAL FORM CHALLENGE ANSWER, or ask login AUDIENCE key KEYHEX, or ask login AUDIENCE "
		           "certificate SHA256\n"),
		      "odd hex was read");
		/* ONE COUNT, however the password is guessed at. */
		{
			static fzn_node_auth_guess_t counts[4096];

			auth.guesses = counts;
			for (i = 0; i < 10; i++)
				(void)say(FZN_ORIGIN_SAME_USER, i % 2 ? ASKED WRONG : "ask login network password login:kai no",
				          reply, sizeof(reply));
			(void)say(FZN_ORIGIN_SAME_USER, ASKED RIGHT, reply, sizeof(reply));
			CHECK(strstr(reply, "too%20many") != NULL, "guessing both ways gave twice the guesses");
			auth.guesses = NULL;
		}
		/* A NEW PASSWORD ends the old one's answers; one the form cannot
		 * take keeps none. */
		CHECK(said("set login-password login:kai other", "ok\n") && said(ASKED RIGHT, wrong),
		      "the old password's answer outlived it");
		CHECK(said("set login-password login:kai %ff", "ok\n") && said(ASKED RIGHT, anew) && sealed_n == n + 1,
		      "a password with no secret of the form left the last one's");
		CHECK(said("set login-password login:kai clientPass", "ok\n") && said(ASKED RIGHT, admit), "fixture: kai again");
		/* BETWEEN HOSTS, the proof with it. */
		hex(ha, host_a);
		other = auth;
		other.decided = NULL;
		auth.relay = relay;
		(void)snprintf(decide_value, sizeof(decide_value), "%s", ha);
		(void)snprintf(admit, sizeof(admit), "ok admit login:kai kept %s vlan=4 41c00c584bd2d91c4017a2a12fa59f3f\n", ha);
		CHECK(said(ASKED RIGHT, admit), "a relayed answer did not let in, with its proof");
		decide_value[0] = '\0';
		/* THE LAST LOGIN TAKES IT ALL. */
		CHECK(said("remove login network login:kai", "ok\n") && sealed_n == n, "a form's secret outlived the login");
		(void)put(NULL, "auth/method/network", 19u, 0, NULL, 0);
	}

	/* THE WIRE's SHAPES, sec 1753: cut anywhere, or with a byte over, refused
	 * and nothing left behind. */
	{
		static const uint8_t chal[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
		uint8_t wire[FZN_AUTH_WIRE_MAX];
		fzn_node_auth_question_t q;
		fzn_node_auth_asked_t a;
		fzn_node_auth_verdict_t v, back;
		size_t n, i;
		int taken = 0;

		memset(&q, 0, sizeof(q));
		q.audience = "network";
		q.principal = "login:al";
		q.method = "challenge";
		q.form = "mschap";
		q.challenge = chal;
		q.challenge_len = 8u;
		q.credential = chal;
		q.credential_len = 8u;
		n = fzn_node_auth_question_write(&q, wire, sizeof(wire));
		CHECK(n && fzn_node_auth_question_read(wire, n, &a) && !strcmp(a.q.principal, "login:al")
		              && !strcmp(a.q.form, "mschap") && a.q.challenge_len == 8u && !memcmp(a.q.challenge, chal, 8u)
		              && !strcmp(a.q.audience, "network") && !strcmp(a.q.method, "challenge") && !a.q.asker,
		      "a challenge did not come back as it was asked");
		for (i = 0; i < n; i++)
			taken += fzn_node_auth_question_read(wire, i, &a) || a.principal[0];
		wire[n] = 0;
		taken += fzn_node_auth_question_read(wire, n + 1u, &a);
		CHECK(!taken, "a question cut short or with a byte over was read");
		memset(&v, 0, sizeof(v));
		v.admit = 1;
		(void)snprintf(v.principal, sizeof(v.principal), "login:al");
		(void)snprintf(v.source, sizeof(v.source), "kept");
		memset(v.attributes, 'a', FZN_AUTH_ATTRIBUTES_MAX);
		v.proof_len = 16u;
		memset(v.proof, 9, 16u);
		n = fzn_node_auth_verdict_write(&v, wire, sizeof(wire));
		CHECK(n && fzn_node_auth_verdict_read(wire, n, &back) && back.admit && back.proof_len == 16u
		              && !memcmp(back.proof, v.proof, 16u) && !strcmp(back.attributes, v.attributes),
		      "a verdict did not come back as it was given");
		for (i = 0, taken = 0; i < n; i++)
			taken += fzn_node_auth_verdict_read(wire, i, &back) || back.admit || back.principal[0];
		CHECK(!taken, "a verdict cut short admitted, or left a name behind");
	}

	/* A CERTIFICATE, stage 4: whose it is, each taken away alone. */
#define PHONE "ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12"
#define LAPTOP "cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34"
#define TWIN "ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab13"
	{
		char nobody[200];

		(void)snprintf(nobody, sizeof(nobody), "ok refuse nobody's%%20certificate%%2c%%20sha256%%20ab12ab12ab12ab12 %s\n",
		               self_hex);
		CHECK(said("set login network login:ivy vlan=5", "ok\n")
		              && said("set login-certificate login:ivy " PHONE " ivy's phone", "ok\n")
		              && said("set login-certificate login:ivy " LAPTOP, "ok\n"),
		      "a login's certificates were not kept");
		(void)snprintf(want, sizeof(want), "ok admit login:ivy kept %s vlan=5\n", self_hex);
		CHECK(said("ask login network certificate " PHONE, want) && said("ask login network certificate " LAPTOP, want),
		      "a certificate's holder was not admitted as themselves");
		(void)snprintf(want, sizeof(want), "ok refuse no%%20login%%20for%%20that%%20principal %s\n", self_hex);
		CHECK(said("ask login printers certificate " PHONE, want), "a certificate let its holder in where they have no login");
		/* THE SAME 24 DIGITS and another end is another certificate. */
		CHECK(said("ask login network certificate " TWIN, nobody), "a certificate was taken by the part of its print that names its cell");
		CHECK(said("list login-certificate",
		           "ok 0 2 0 login:ivy," PHONE ",ivy's%20phone login:ivy," LAPTOP ",-\n")
		              && said("list login-certificate 1", "ok 1 1 0 login:ivy," LAPTOP ",-\n"),
		      "the certificates were not listed with their holder and device");
		CHECK(said("remove login-certificate " PHONE, "ok\n") && said("ask login network certificate " PHONE, nobody),
		      "a certificate taken away still let in");
		(void)snprintf(want, sizeof(want), "ok admit login:ivy kept %s vlan=5\n", self_hex);
		CHECK(said("ask login network certificate " LAPTOP, want), "taking one certificate away took the other");
		/* CONTINUED AFTER A NAME, which no change between pages moves. */
		CHECK(said("set login paged login:b x", "ok\n") && said("set login paged login:b!c", "ok\n")
		              && said("set login paged login:d", "ok\n")
		              && said("list login paged after login:b", "ok 1 2 0 login:b!c,- login:d,-\n")
		              && said("remove login paged login:b", "ok\n")
		              && said("list login paged after login:b", "ok 0 2 0 login:b!c,- login:d,-\n")
		              && said("list login paged after login:d", "ok 2 0 0\n")
		              && said("list login paged after", "malformed list login AUDIENCE [FROM | after PRINCIPAL]\n"),
		      "a list continued after a name missed or repeated a login");
		/* THE LAST LOGIN TAKES ALL WITH IT; one of two does not. */
		CHECK(said("set login network login:kim", "ok\n") && said("set login printers login:kim", "ok\n")
		              && said("set login-password login:kim pw", "ok\n")
		              && said("set login-certificate login:kim " PHONE, "ok\n")
		              && said("remove login printers login:kim", "ok\n"),
		      "fixture: kim in two places");
		(void)snprintf(want, sizeof(want), "ok admit login:kim kept %s -\n", self_hex);
		CHECK(said("ask login network certificate " PHONE, want) && said("ask login network password login:kim pw", want),
		      "one login of two taken away took the password or the certificate");
		CHECK(said("remove login network login:kim", "ok\n") && said("set login network login:kim", "ok\n")
		              && said("ask login network certificate " PHONE, nobody),
		      "a removed person's certificate came back with their name");
		(void)snprintf(want, sizeof(want), "ok refuse no%%20password%%20is%%20kept%%20here%%20for%%20that%%20principal %s\n",
		               self_hex);
		CHECK(said("ask login network password login:kim pw", want), "a removed person's password came back with their name");
		(void)snprintf(want, sizeof(want), "ok admit login:ivy kept %s vlan=5\n", self_hex);
		CHECK(said("ask login network certificate " LAPTOP, want), "another's certificate went with the one removed");
		/* A FUZZNET KEY'S CERTIFICATE is decided as the key. */
		(void)snprintf(line, sizeof(line), "set login-certificate fuzznet:%s " PHONE, dev_hex);
		CHECK(said(line, "ok\n"), "a device's certificate was not kept");
		device_granted = 1;
		(void)snprintf(want, sizeof(want), "ok admit fuzznet:%s chain %s -\n", person_hex, self_hex);
		CHECK(said("ask login network certificate " PHONE, want), "a device's certificate was not admitted by its chain");
		device_granted = 0;
		(void)snprintf(want, sizeof(want), "ok refuse no%%20login%%20for%%20that%%20principal %s\n", self_hex);
		CHECK(said("ask login network certificate " PHONE, want), "a revoked device's certificate was admitted");
		/* RELAYED in its line form. */
		{
			char ha[65];

			hex(ha, host_a);
			(void)snprintf(decide_value, sizeof(decide_value), "%s", ha);
			(void)snprintf(want, sizeof(want), "ok admit login:ivy kept %s vlan=5\n", ha);
			CHECK(said("ask login network certificate " LAPTOP, want), "a certificate was not relayed");
			decide_value[0] = '\0';
		}
		CHECK(said("set login-certificate login:ivy nothex", "malformed set login-certificate PRINCIPAL SHA256 [LABEL]\n")
		              && said("set login-certificate ivy " PHONE, "malformed set login-certificate PRINCIPAL SHA256 [LABEL]\n")
		              && said("remove login-certificate " PHONE " x", "malformed remove login-certificate SHA256\n")
		              && said("list login-certificate x", "malformed list login-certificate [FROM | after PRINCIPAL,SHA256]\n"),
		      "a certificate's verb out of shape was taken");
		CHECK(put(NULL, "auth/certificate/ab12ab12ab12ab12ab12ab12", 41u, 1, (const uint8_t *)"garbage", 7u) == NULL
		              && said("ask login network certificate " PHONE, nobody),
		      "a certificate's row out of shape was read");
	}

	/* AN OUTSIDE AUTHORITY'S ANSWER, stage 3: its two words, and nothing
	 * else read as an admission. */
	{
		fzn_node_auth_verdict_t v;
		char long_one[200];

		memset(&v, 0, sizeof(v));
		CHECK(fzn_node_auth_outside_read((const uint8_t *)"admit vlan=3 a=b\n", 17u, &v) && v.admit
		              && !strcmp(v.attributes, "vlan=3 a=b"),
		      "an outside admission was not read with its attributes");
		memset(&v, 0, sizeof(v));
		CHECK(fzn_node_auth_outside_read((const uint8_t *)"admit", 5u, &v) && v.admit && !v.attributes[0]
		              && fzn_node_auth_outside_read((const uint8_t *)"refuse corp says no", 19u, &v)
		              && !v.admit && !strcmp(v.why, "corp says no"),
		      "a bare admission or a refusal was not read");
		memset(&v, 0, sizeof(v));
		memset(long_one, 'x', sizeof(long_one));
		memcpy(long_one, "admit ", 6u);
		CHECK(!fzn_node_auth_outside_read((const uint8_t *)"admitted", 8u, &v)
		              && !fzn_node_auth_outside_read((const uint8_t *)"", 0u, &v)
		              && !fzn_node_auth_outside_read((const uint8_t *)"admit a\tb", 9u, &v)
		              && !fzn_node_auth_outside_read((const uint8_t *)long_one, sizeof(long_one), &v)
		              && fzn_node_auth_outside_read((const uint8_t *)"unknown", 7u, &v) == -1
		              && !v.admit,
		      "an outside answer out of shape admitted, or `unknown` was not read");
	}

	/* THE LINE FORMS round-trip a key question. */
	{
		fzn_node_auth_question_t q;
		char l[200];

		memset(&q, 0, sizeof(q));
		q.audience = "network";
		q.method = "key";
		q.principal = "";
		q.credential = device;
		q.credential_len = 32u;
		(void)snprintf(want, sizeof(want), "network key %s", dev_hex);
		CHECK(fzn_node_auth_question_line(&q, l, sizeof(l)) == strlen(want) && !strcmp(l, want),
		      "a key question's line was not its words");
	}

	/* THE VERIFIER: its own cost read back, a tampered one refused. */
	{
		static const uint8_t salt[FZN_PASSWORD_MONOCYPHER_SALT] = { 1 };
		char v[FZN_PASSWORD_MONOCYPHER_MAX];
		size_t n = fzn_password_monocypher_make((const uint8_t *)"pw", 2u, salt, 16u, 2u, v,
		                                        sizeof(v));

		CHECK(n && n <= 76u && !strncmp(v, "a2$16$2$", 8u)
		              && fzn_password_monocypher_check((const uint8_t *)v, n, (const uint8_t *)"pw", 2u)
		              && !fzn_password_monocypher_check((const uint8_t *)v, n, (const uint8_t *)"pW", 2u),
		      "a verifier did not check its own password alone");
		v[n - 1u] = v[n - 1u] == '0' ? '1' : '0';
		CHECK(!fzn_password_monocypher_check((const uint8_t *)v, n, (const uint8_t *)"pw", 2u),
		      "a tampered verifier still checked");
		/* THE FIRST FORM, still read: 32 bytes of hash, in hex. */
		{
			uint8_t h[32], *work = malloc(8u * 1024u);
			crypto_argon2_config cfg = { CRYPTO_ARGON2_ID, 8u, 1u, 1u };
			crypto_argon2_inputs in = { (const uint8_t *)"pw", salt, 2u, 16u };
			char old[200];
			int at, i;

			if (work)
				crypto_argon2(h, 32u, work, cfg, in, crypto_argon2_no_extras);
			free(work);
			at = snprintf(old, sizeof(old), "argon2id$m=8$t=1$");
			for (i = 0; i < 16; i++)
				at += snprintf(old + at, sizeof(old) - (size_t)at, "%02x", salt[i]);
			at += snprintf(old + at, sizeof(old) - (size_t)at, "$");
			for (i = 0; i < 32; i++)
				at += snprintf(old + at, sizeof(old) - (size_t)at, "%02x", h[i]);
			CHECK(work && fzn_password_monocypher_check((const uint8_t *)old, (size_t)at, (const uint8_t *)"pw", 2u)
			              && !fzn_password_monocypher_check((const uint8_t *)old, (size_t)at,
			                                                (const uint8_t *)"px", 2u),
			      "a verifier of the first form was not read");
		}
		CHECK(!fzn_password_monocypher_check((const uint8_t *)"argon2id$m=1$t=1$00$00", 22u,
		                                     (const uint8_t *)"pw", 2u)
		              && fzn_password_monocypher_make((const uint8_t *)"pw", 2u, salt, 4u, 1u, v,
		                                              sizeof(v))
		                         == 0,
		      "a verifier below the least cost was taken");
	}

	if (failures) {
		fprintf(stderr, "auth_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("auth_test: all %d checks passed\n", checks);
	return 0;
}
