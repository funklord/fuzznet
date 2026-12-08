/* Who may log in: the estate's logins and their verdicts. node/auth.h. */

#include "auth.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../constant_time/constant_time.h"
#include "../chain/service.h"
#include "../local/escape.h"
#include "../state/setting.h"

#define REPLY(...) ((size_t)snprintf(reply, cap, __VA_ARGS__))
#define ID_HEX 24u
/* `auth/login/` AUDIENCE `/` ID, and `auth/password/` ID. */
#define LOGIN_PREFIX "auth/login/"
#define PASSWORD_PREFIX "auth/password/"
#define KEY_MAX 64u

static int word_ok(const char *w, size_t n, size_t max)
{
	size_t i;

	if (!w || !n || n > max)
		return 0;
	for (i = 0; i < n; i++)
		if (!((w[i] >= 'a' && w[i] <= 'z') || (w[i] >= '0' && w[i] <= '9') || w[i] == '-'))
			return 0;
	return 1;
}

int fzn_node_auth_audience_ok(const char *audience, size_t len)
{
	return word_ok(audience, len, FZN_AUTH_AUDIENCE_MAX);
}

int fzn_node_auth_principal_ok(const char *principal, size_t len)
{
	const char *colon = principal ? memchr(principal, ':', len) : NULL;
	size_t source, i;

	if (!colon)
		return 0;
	source = (size_t)(colon - principal);
	if (!word_ok(principal, source, FZN_AUTH_SOURCE_MAX) || len - source - 1u == 0
	    || len - source - 1u > FZN_AUTH_NAME_MAX)
		return 0;
	/* A NAME IS BYTES OF ITS SOURCE'S, but never a control character, so
	 * an operator's log line shows what it names. */
	for (i = source + 1u; i < len; i++)
		if ((unsigned char)principal[i] < 0x20u || principal[i] == 0x7f)
			return 0;
	return 1;
}

static fzn_chain_err_t named(const char *prefix, uint32_t service, uint32_t product,
                             const char *audience, size_t len, const fzn_hash_ops_t *hash,
                             fzn_cap_id_t *out)
{
	char name[32u + FZN_AUTH_AUDIENCE_MAX];
	size_t p = strlen(prefix);

	if (!fzn_node_auth_audience_ok(audience, len))
		return FZN_CHAIN_ERR_MALFORMED;
	memcpy(name, prefix, p);
	memcpy(name + p, audience, len);
	return fzn_service_capability(service, product, (const uint8_t *)name, p + len, hash, out);
}

fzn_chain_err_t fzn_node_auth_capability(uint32_t service, uint32_t product, const char *audience,
                                         size_t len, const fzn_hash_ops_t *hash,
                                         fzn_cap_id_t *out)
{
	return named(FZN_AUTH_CAPABILITY_PREFIX, service, product, audience, len, hash, out);
}

fzn_chain_err_t fzn_node_auth_login_capability(uint32_t service, uint32_t product,
                                               const char *audience, size_t len,
                                               const fzn_hash_ops_t *hash, fzn_cap_id_t *out)
{
	return named(FZN_AUTH_LOGIN_PREFIX, service, product, audience, len, hash, out);
}

/* ID_HEX digits of the principal's hash into `out`: 1, or 0. */
static int principal_id(const fzn_node_auth_t *auth, const char *principal, size_t len,
                        char out[ID_HEX + 1u])
{
	static const char hex[] = "0123456789abcdef";
	uint8_t h[32];
	size_t i;

	if (!auth->hash || !auth->hash->hash
	    || auth->hash->hash(auth->hash->ctx, h, sizeof(h), (const uint8_t *)principal, len) != 1)
		return 0;
	for (i = 0; i < ID_HEX / 2u; i++) {
		out[2u * i] = hex[h[i] >> 4];
		out[2u * i + 1u] = hex[h[i] & 15u];
	}
	out[ID_HEX] = '\0';
	return 1;
}

static size_t login_key(const fzn_node_auth_t *auth, const char *audience, size_t audience_len,
                        const char *principal, size_t len, char key[KEY_MAX + 1u])
{
	char id[ID_HEX + 1u];
	int n;

	if (!principal_id(auth, principal, len, id))
		return 0;
	n = snprintf(key, KEY_MAX + 1u, LOGIN_PREFIX "%.*s/%s", (int)audience_len, audience, id);
	return n > 0 && (size_t)n <= KEY_MAX ? (size_t)n : 0u;
}

static size_t password_key(const fzn_node_auth_t *auth, const char *principal, size_t len,
                           char key[KEY_MAX + 1u])
{
	char id[ID_HEX + 1u];
	int n;

	if (!principal_id(auth, principal, len, id))
		return 0;
	n = snprintf(key, KEY_MAX + 1u, PASSWORD_PREFIX "%s", id);
	return n > 0 && (size_t)n <= KEY_MAX ? (size_t)n : 0u;
}

/* A LOGIN'S ROW, `PRINCIPAL [ATTRIBUTES]` both escaped, read back: 1 with
 * both unescaped (attributes empty for none), or 0 for a row out of shape
 * -- written past the verbs, by `set setting`, and read as no login. */
static int row_read(const uint8_t *value, size_t len, char principal[FZN_AUTH_PRINCIPAL_MAX + 1u],
                    char attributes[FZN_AUTH_ATTRIBUTES_MAX + 1u])
{
	const uint8_t *space = memchr(value, ' ', len);
	size_t p_len = space ? (size_t)(space - value) : len, got = 0;

	if (!fzn_unescape(value, p_len, (uint8_t *)principal, FZN_AUTH_PRINCIPAL_MAX, &got)
	    || !fzn_node_auth_principal_ok(principal, got))
		return 0;
	principal[got] = '\0';
	attributes[0] = '\0';
	if (space) {
		size_t a_len = 0;

		if (!fzn_unescape(space + 1, len - p_len - 1u, (uint8_t *)attributes,
		                  FZN_AUTH_ATTRIBUTES_MAX, &a_len))
			return 0;
		attributes[a_len] = '\0';
	}
	return 1;
}

static void refuse(fzn_node_auth_verdict_t *v, const char *why)
{
	v->admit = 0;
	(void)snprintf(v->why, sizeof(v->why), "%s", why);
}

/* WHOSE `key` IS, as a principal: `fuzznet:ROOTHEX`. */
static void key_principal(const fzn_node_auth_t *auth, const uint8_t key[FZN_PUBKEY_LEN],
                          char out[FZN_AUTH_PRINCIPAL_MAX + 1u])
{
	static const char hex[] = "0123456789abcdef";
	uint8_t root[FZN_PUBKEY_LEN];
	size_t i, p = sizeof("fuzznet:") - 1u;

	if (!auth->whose || !auth->whose(auth->ctx, key, root))
		memcpy(root, key, sizeof(root));
	memcpy(out, "fuzznet:", p);
	for (i = 0; i < FZN_PUBKEY_LEN; i++) {
		out[p + 2u * i] = hex[root[i] >> 4];
		out[p + 2u * i + 1u] = hex[root[i] & 15u];
	}
	out[p + 2u * FZN_PUBKEY_LEN] = '\0';
}

static int hex_key(const uint8_t *w, size_t n, uint8_t key[FZN_PUBKEY_LEN])
{
	size_t i;

	if (n != 2u * FZN_PUBKEY_LEN)
		return 0;
	for (i = 0; i < n; i++) {
		uint8_t c = w[i], d;

		if (c >= '0' && c <= '9')
			d = (uint8_t)(c - '0');
		else if (c >= 'a' && c <= 'f')
			d = (uint8_t)(c - 'a' + 10);
		else if (c >= 'A' && c <= 'F')
			d = (uint8_t)(c - 'A' + 10);
		else
			return 0;
		key[i / 2u] = (uint8_t)(i % 2u ? key[i / 2u] | d : d << 4);
	}
	return 1;
}

static void decide_kept(const fzn_node_auth_t *auth, const fzn_node_auth_question_t *q,
                        fzn_node_auth_verdict_t *v)
{
	size_t a_len = strlen(q->audience), p_len, value_len = 0, key_len;
	uint8_t value[FZN_SETTING_VALUE_MAX];
	char key[KEY_MAX + 1u], principal[FZN_AUTH_PRINCIPAL_MAX + 1u];
	int password = strcmp(q->method, "password") == 0, chained = 0;

	if (password) {
		(void)snprintf(v->principal, sizeof(v->principal), "%s", q->principal);
	} else {
		uint8_t k[FZN_PUBKEY_LEN];

		if (q->credential_len != FZN_PUBKEY_LEN) {
			refuse(v, "a key is 32 bytes");
			return;
		}
		memcpy(k, q->credential, sizeof(k));
		key_principal(auth, k, v->principal);
		/* THE CAPABILITY GRAPH FIRST: a key granted the audience's login
		 * capability, by a chain that verifies now, is admitted by it. */
		{
			fzn_cap_id_t login;

			chained = auth->holds && auth->login_capability
			          && auth->login_capability(auth->ctx, q->audience, a_len, &login)
			          && auth->holds(auth->ctx, k, &login);
		}
	}
	p_len = strlen(v->principal);
	key_len = login_key(auth, q->audience, a_len, v->principal, p_len, key);
	if (!key_len || !auth->get(auth->ctx, key, key_len, value, &value_len)
	    || !row_read(value, value_len, principal, v->attributes)
	    || strcmp(principal, v->principal) != 0) {
		v->attributes[0] = '\0';
		if (chained) {
			(void)snprintf(v->source, sizeof(v->source), "chain");
			v->admit = 1;
			return;
		}
		/* NO LOGIN KEPT HERE: an outside authority's, where a consumer
		 * plugged one in, for a principal no fuzznet key names. */
		if (password && auth->outside) {
			fzn_node_auth_verdict_t got;

			memset(&got, 0, sizeof(got));
			if (auth->outside(auth->ctx, q, &got)) {
				v->admit = got.admit;
				memcpy(v->attributes, got.attributes, sizeof(v->attributes));
				v->attributes[sizeof(v->attributes) - 1u] = '\0';
				memcpy(v->why, got.why, sizeof(v->why));
				v->why[sizeof(v->why) - 1u] = '\0';
				(void)snprintf(v->source, sizeof(v->source), "outside");
				if (!v->admit && !v->why[0])
					refuse(v, "the outside authority refused");
				return;
			}
		}
		refuse(v, "no login for that principal");
		return;
	}
	(void)snprintf(v->source, sizeof(v->source), chained ? "chain" : "kept");
	if (!password) {
		/* A KEY IS ITS OWN PROOF: whoever asks has checked the key
		 * presented it (the TLS that ended on its host, sec 1737). */
		v->admit = 1;
		return;
	}
	{
		uint8_t verifier[FZN_SETTING_VALUE_MAX];
		size_t verifier_len = 0;

		key_len = password_key(auth, v->principal, p_len, key);
		if (!key_len || !auth->get(auth->ctx, key, key_len, verifier, &verifier_len)) {
			v->attributes[0] = '\0';
			refuse(v, "no password is set for that principal");
			return;
		}
		if (!auth->verifier_check
		    || !auth->verifier_check(auth->ctx, verifier, verifier_len, q->credential,
		                             q->credential_len)) {
			v->attributes[0] = '\0';
			refuse(v, "wrong password");
			return;
		}
	}
	v->admit = 1;
}

int fzn_node_auth_decide(const fzn_node_auth_t *auth, const fzn_node_auth_question_t *q,
                         fzn_node_auth_verdict_t *v)
{
	if (!auth || !auth->get || !q || !v || !q->audience || !q->method || !q->principal
	    || (!q->credential && q->credential_len)
	    || !fzn_node_auth_audience_ok(q->audience, strlen(q->audience)))
		return 0;
	if (strcmp(q->method, "password") == 0) {
		if (!fzn_node_auth_principal_ok(q->principal, strlen(q->principal)))
			return 0;
	} else if (strcmp(q->method, "key") != 0) {
		return 0;
	}
	memset(v, 0, sizeof(*v));
	(void)snprintf(v->audience, sizeof(v->audience), "%s", q->audience);
	decide_kept(auth, q, v);
	if (auth->decided)
		auth->decided(auth->ctx, v);
	return 1;
}

/* ---- the verbs ---- */

static int next_word(const uint8_t **at, size_t *left, const uint8_t **w, size_t *n)
{
	while (*left && **at == ' ') {
		(*at)++;
		(*left)--;
	}
	if (!*left)
		return 0;
	*w = *at;
	while (*left && **at != ' ') {
		(*at)++;
		(*left)--;
	}
	*n = (size_t)(*at - *w);
	return 1;
}

static void skip_spaces(const uint8_t **at, size_t *left)
{
	while (*left && **at == ' ') {
		(*at)++;
		(*left)--;
	}
}

/* A WORD %XX UNDONE into `out`, NUL ended: 1, or 0. */
static int word_text(const uint8_t *w, size_t n, char *out, size_t cap, size_t *len)
{
	if (!fzn_unescape(w, n, (uint8_t *)out, cap - 1u, len))
		return 0;
	out[*len] = '\0';
	return memchr(out, '\0', *len) == NULL;
}

static size_t say_verdict(const fzn_node_auth_t *auth, const fzn_node_auth_verdict_t *v,
                          char *reply, size_t cap)
{
	static const char hex[] = "0123456789abcdef";
	char decider[2u * FZN_PUBKEY_LEN + 1u] = "-", esc[3u * FZN_AUTH_PRINCIPAL_MAX + 1u],
	     more[3u * FZN_AUTH_ATTRIBUTES_MAX + 1u];
	size_t i, w = 0;

	if (auth->self) {
		for (i = 0; i < FZN_PUBKEY_LEN; i++) {
			decider[2u * i] = hex[auth->self[i] >> 4];
			decider[2u * i + 1u] = hex[auth->self[i] & 15u];
		}
		decider[2u * FZN_PUBKEY_LEN] = '\0';
	}
	if (!v->admit) {
		(void)fzn_escape((const uint8_t *)v->why, strlen(v->why), more, sizeof(more) - 1u, &w);
		more[w] = '\0';
		return REPLY("ok refuse %s %s\n", w ? more : "-", decider);
	}
	(void)fzn_escape((const uint8_t *)v->principal, strlen(v->principal), esc, sizeof(esc) - 1u,
	                 &w);
	esc[w] = '\0';
	w = 0;
	(void)fzn_escape((const uint8_t *)v->attributes, strlen(v->attributes), more,
	                 sizeof(more) - 1u, &w);
	more[w] = '\0';
	return REPLY("ok admit %s %s %s %s\n", esc, v->source, decider, w ? more : "-");
}

static size_t ask_login(const fzn_node_auth_t *auth, const uint8_t *at, size_t left, char *reply,
                        size_t cap)
{
	static const char USAGE[] = "malformed ask login AUDIENCE password PRINCIPAL PASSWORD, or "
	                            "ask login AUDIENCE key KEYHEX\n";
	char audience[FZN_AUTH_AUDIENCE_MAX + 1u], method[16], principal[FZN_AUTH_PRINCIPAL_MAX + 1u];
	uint8_t password[FZN_AUTH_PASSWORD_MAX + 1u], key[FZN_PUBKEY_LEN];
	fzn_node_auth_question_t q;
	fzn_node_auth_verdict_t v;
	const uint8_t *w;
	size_t n, len = 0;
	int ok;

	if (!next_word(&at, &left, &w, &n) || !fzn_node_auth_audience_ok((const char *)w, n))
		return REPLY("%s", USAGE);
	memcpy(audience, w, n);
	audience[n] = '\0';
	if (!next_word(&at, &left, &w, &n) || n >= sizeof(method))
		return REPLY("%s", USAGE);
	memcpy(method, w, n);
	method[n] = '\0';
	memset(&q, 0, sizeof(q));
	q.audience = audience;
	q.method = method;
	if (strcmp(method, "password") == 0) {
		if (!next_word(&at, &left, &w, &n)
		    || !word_text(w, n, principal, sizeof(principal), &len)
		    || !fzn_node_auth_principal_ok(principal, len) || !next_word(&at, &left, &w, &n)
		    || !fzn_unescape(w, n, password, FZN_AUTH_PASSWORD_MAX, &len) || left)
			return REPLY("%s", USAGE);
		q.principal = principal;
		q.credential = password;
		q.credential_len = len;
	} else if (strcmp(method, "key") == 0) {
		if (!next_word(&at, &left, &w, &n) || !hex_key(w, n, key) || left)
			return REPLY("%s", USAGE);
		q.principal = "";
		q.credential = key;
		q.credential_len = sizeof(key);
	} else {
		return REPLY("%s", USAGE);
	}
	ok = fzn_node_auth_decide(auth, &q, &v);
	fzn_wipe(password, sizeof(password));
	if (!ok)
		return REPLY("%s", USAGE);
	return say_verdict(auth, &v, reply, cap);
}

static size_t put_said(const fzn_node_auth_t *auth, const char *key, size_t key_len, int set,
                       const uint8_t *value, size_t value_len, char *reply, size_t cap)
{
	const char *why = auth->put ? auth->put(auth->ctx, key, key_len, set, value, value_len)
	                            : "this host keeps no logins";

	if (why)
		return REPLY("error %s\n", why);
	return REPLY("ok\n");
}

static size_t set_login(const fzn_node_auth_t *auth, int set, const uint8_t *at, size_t left,
                        char *reply, size_t cap)
{
	char audience[FZN_AUTH_AUDIENCE_MAX + 1u], principal[FZN_AUTH_PRINCIPAL_MAX + 1u],
	     attributes[FZN_AUTH_ATTRIBUTES_MAX + 1u], key[KEY_MAX + 1u];
	char value[FZN_SETTING_VALUE_MAX + 1u];
	const uint8_t *w;
	size_t n, len = 0, a_len = 0, key_len, v = 0, e = 0;

	if (!next_word(&at, &left, &w, &n) || !fzn_node_auth_audience_ok((const char *)w, n))
		goto usage;
	memcpy(audience, w, n);
	audience[n] = '\0';
	if (!next_word(&at, &left, &w, &n) || !word_text(w, n, principal, sizeof(principal), &len)
	    || !fzn_node_auth_principal_ok(principal, len))
		goto usage;
	skip_spaces(&at, &left);
	if (!set && left)
		goto usage;
	if (left && !word_text(at, left, attributes, sizeof(attributes), &a_len))
		goto usage;
	attributes[a_len] = '\0';
	key_len = login_key(auth, audience, strlen(audience), principal, len, key);
	if (!key_len)
		return REPLY("error the login could not be named\n");
	if (!set)
		return put_said(auth, key, key_len, 0, NULL, 0, reply, cap);
	if (fzn_escape((const uint8_t *)principal, len, value, sizeof(value) - 1u, &v) != len)
		return REPLY("error the login does not fit a setting\n");
	if (a_len) {
		if (v + 1u >= sizeof(value) - 1u)
			return REPLY("error the login does not fit a setting\n");
		value[v++] = ' ';
		if (fzn_escape((const uint8_t *)attributes, a_len, value + v, FZN_SETTING_VALUE_MAX - v,
		               &e)
		    != a_len)
			return REPLY("error the attributes do not fit a setting\n");
		v += e;
	}
	return put_said(auth, key, key_len, 1, (const uint8_t *)value, v, reply, cap);
usage:
	return REPLY(set ? "malformed set login AUDIENCE PRINCIPAL [ATTRIBUTES]\n"
	                 : "malformed remove login AUDIENCE PRINCIPAL\n");
}

static size_t set_password(const fzn_node_auth_t *auth, int set, const uint8_t *at, size_t left,
                           char *reply, size_t cap)
{
	char principal[FZN_AUTH_PRINCIPAL_MAX + 1u], key[KEY_MAX + 1u], verifier[FZN_SETTING_VALUE_MAX];
	uint8_t password[FZN_AUTH_PASSWORD_MAX];
	const uint8_t *w;
	size_t n, len = 0, p_len = 0, v_len, key_len;

	if (!next_word(&at, &left, &w, &n) || !word_text(w, n, principal, sizeof(principal), &len)
	    || !fzn_node_auth_principal_ok(principal, len))
		goto usage;
	key_len = password_key(auth, principal, len, key);
	if (!key_len)
		return REPLY("error the login could not be named\n");
	if (!set)
		return left && (skip_spaces(&at, &left), left) ? REPLY("malformed remove login-password PRINCIPAL\n")
		                                               : put_said(auth, key, key_len, 0, NULL, 0, reply, cap);
	if (!next_word(&at, &left, &w, &n) || left
	    || !fzn_unescape(w, n, password, sizeof(password), &p_len) || !p_len)
		goto usage;
	v_len = auth->verifier_make ? auth->verifier_make(auth->ctx, password, p_len, verifier,
	                                                  sizeof(verifier))
	                            : 0u;
	fzn_wipe(password, sizeof(password));
	if (!v_len || v_len > sizeof(verifier))
		return REPLY("error no verifier could be made\n");
	return put_said(auth, key, key_len, 1, (const uint8_t *)verifier, v_len, reply, cap);
usage:
	fzn_wipe(password, sizeof(password));
	return REPLY("malformed set login-password PRINCIPAL PASSWORD\n");
}

typedef struct listed {
	char principal[FZN_AUTH_PRINCIPAL_MAX + 1u];
	char attributes[FZN_AUTH_ATTRIBUTES_MAX + 1u];
} listed_t;

typedef struct gather {
	listed_t *rows;
	size_t n, cap;
	int failed;
} gather_t;

static void gather_one(void *ctx, const char *key, size_t key_len, const uint8_t *value,
                       size_t value_len)
{
	gather_t *g = ctx;

	(void)key;
	(void)key_len;
	if (g->failed)
		return;
	if (g->n == g->cap) {
		size_t want = g->cap ? 2u * g->cap : 32u;
		listed_t *more = realloc(g->rows, want * sizeof(*more));

		if (!more) {
			g->failed = 1;
			return;
		}
		g->rows = more;
		g->cap = want;
	}
	if (row_read(value, value_len, g->rows[g->n].principal, g->rows[g->n].attributes))
		g->n++;
}

static int by_principal(const void *a, const void *b)
{
	return strcmp(((const listed_t *)a)->principal, ((const listed_t *)b)->principal);
}

static size_t list_login(const fzn_node_auth_t *auth, const uint8_t *at, size_t left, char *reply,
                         size_t cap)
{
	char prefix[sizeof(LOGIN_PREFIX) + FZN_AUTH_AUDIENCE_MAX + 1u];
	gather_t g = { NULL, 0, 0, 0 };
	const uint8_t *w;
	size_t n, from = 0, i, at_out, shown = 0;
	int p;

	if (!next_word(&at, &left, &w, &n) || !fzn_node_auth_audience_ok((const char *)w, n))
		return REPLY("malformed list login AUDIENCE [FROM]\n");
	p = snprintf(prefix, sizeof(prefix), LOGIN_PREFIX "%.*s/", (int)n, (const char *)w);
	if (next_word(&at, &left, &w, &n)) {
		if (left || n > 9u)
			return REPLY("malformed list login AUDIENCE [FROM]\n");
		for (i = 0; i < n; i++) {
			if (w[i] < '0' || w[i] > '9')
				return REPLY("malformed list login AUDIENCE [FROM]\n");
			from = from * 10u + (size_t)(w[i] - '0');
		}
	}
	if (!auth->each || !auth->each(auth->ctx, prefix, (size_t)p, gather_one, &g) || g.failed) {
		free(g.rows);
		return REPLY("error the logins could not be read\n");
	}
	if (g.n > 1u)
		qsort(g.rows, g.n, sizeof(*g.rows), by_principal);
	/* THE HEAD IS WRITTEN LAST, once SHOWN and MORE are known: room is
	 * kept for its longest. */
	at_out = 48u;
	for (i = from; i < g.n && at_out < cap; i++) {
		char e1[3u * FZN_AUTH_PRINCIPAL_MAX + 1u], e2[3u * FZN_AUTH_ATTRIBUTES_MAX + 1u];
		size_t w1 = 0, w2 = 0;
		int k;

		(void)fzn_escape((const uint8_t *)g.rows[i].principal, strlen(g.rows[i].principal), e1,
		                 sizeof(e1) - 1u, &w1);
		e1[w1] = '\0';
		(void)fzn_escape((const uint8_t *)g.rows[i].attributes, strlen(g.rows[i].attributes),
		                 e2, sizeof(e2) - 1u, &w2);
		e2[w2] = '\0';
		k = snprintf(reply + at_out, cap - at_out, " %s,%s", e1, w2 ? e2 : "-");
		if (k < 0 || (size_t)k + 2u > cap - at_out)
			break;
		at_out += (size_t)k;
		shown++;
	}
	{
		char head[48];
		int h = snprintf(head, sizeof(head), "ok %zu %zu %d", from, shown,
		                 from + shown < g.n ? 1 : 0);

		free(g.rows);
		if (h < 0 || (size_t)h > 48u || at_out + 2u > cap)
			return REPLY("error the reply does not fit\n");
		memmove(reply + h, reply + 48u, at_out - 48u);
		memcpy(reply, head, (size_t)h);
		at_out = at_out - 48u + (size_t)h;
		reply[at_out++] = '\n';
		reply[at_out] = '\0';
		return at_out;
	}
}

size_t fzn_node_auth_local(void *ctx, fzn_origin_t origin, const fzn_request_t *request,
                           char *reply, size_t cap)
{
	const fzn_node_auth_t *auth = ctx;
	const uint8_t *at = request ? request->arg : NULL, *w;
	size_t left = request ? request->arg_len : 0u, n;
	int ask;

	if (!auth || !at || !reply || cap < 64u || !next_word(&at, &left, &w, &n))
		return 0;
	ask = request->parsed == FZN_VERB_NONE && request->verb_len == 3u
	      && memcmp(request->verb, "ask", 3u) == 0;
	if (n == 5u && memcmp(w, "login", 5u) == 0) {
		if (!ask && request->parsed != FZN_VERB_SET && request->parsed != FZN_VERB_REMOVE
		    && request->parsed != FZN_VERB_LIST)
			return 0;
	} else if (n == 14u && memcmp(w, "login-password", 14u) == 0) {
		if (request->parsed != FZN_VERB_SET && request->parsed != FZN_VERB_REMOVE)
			return 0;
	} else {
		return 0;
	}
	/* THIS NODE'S OWN USER ONLY: a remote question comes by way of the
	 * relay (sec 1737's second stage), not this verb. */
	if (origin != FZN_ORIGIN_SAME_USER)
		return REPLY("denied the logins are this host's user's\n");
	if (n == 14u)
		return set_password(auth, request->parsed == FZN_VERB_SET, at, left, reply, cap);
	if (ask)
		return ask_login(auth, at, left, reply, cap);
	if (request->parsed == FZN_VERB_LIST)
		return list_login(auth, at, left, reply, cap);
	return set_login(auth, request->parsed == FZN_VERB_SET, at, left, reply, cap);
}
