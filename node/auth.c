/* Who may log in: the estate's logins and their verdicts. node/auth.h. */

#include "auth.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../constant_time/constant_time.h"
#include "../chain/service.h"
#include "../local/escape.h"
#include "../state/schema.h"
#include "../state/setting.h"

#define REPLY(...) ((size_t)snprintf(reply, cap, __VA_ARGS__))
#define ID_HEX 24u
/* `auth/login/` AUDIENCE `/` ID, `auth/password/` ID, and
 * `auth/certificate/` the first ID_HEX digits of its SHA-256. */
#define LOGIN_PREFIX "auth/login/"
#define PASSWORD_PREFIX "auth/password/"
#define MARK_PREFIX "auth/password-mark/"
#define FORM_PREFIX "auth/form/"
#define METHOD_PREFIX "auth/method/"
#define CERTIFICATE_PREFIX "auth/certificate/"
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

static size_t form_key(const char *form, const char *id, char key[KEY_MAX + 1u])
{
	const int n = snprintf(key, KEY_MAX + 1u, FORM_PREFIX "%s/%.*s", form, (int)ID_HEX, id);

	return n > 0 && (size_t)n <= KEY_MAX ? (size_t)n : 0u;
}

/* WHETHER `form` IS AMONG THE WORDS of `value`. */
static int names_form(const uint8_t *value, size_t len, const char *form)
{
	const size_t n = strlen(form);
	size_t at = 0;

	while (at < len) {
		size_t end = at;

		while (end < len && value[end] != ' ')
			end++;
		if (end - at == n && !memcmp(value + at, form, n))
			return 1;
		at = end + 1u;
	}
	return 0;
}

/* WHETHER `audience` TAKES `form`. */
static int takes(const fzn_node_auth_t *auth, const char *audience, size_t audience_len, const char *form)
{
	uint8_t value[FZN_SETTING_VALUE_MAX];
	char key[KEY_MAX + 1u];
	size_t len = 0;
	const int n = snprintf(key, sizeof(key), METHOD_PREFIX "%.*s", (int)audience_len, audience);

	return n > 0 && (size_t)n < sizeof(key) && auth->get(auth->ctx, key, (size_t)n, value, &len)
	       && names_form(value, len, form);
}

/* WHETHER ANY AUDIENCE `id` HAS A LOGIN TO takes `form`. */
typedef struct form_wanted {
	const fzn_node_auth_t *auth;
	const char *id, *form;
	int wanted;
} form_wanted_t;

static void form_wanted_by(void *ctx, const char *key, size_t key_len, const uint8_t *value, size_t value_len)
{
	const size_t head = sizeof(LOGIN_PREFIX) - 1u;
	form_wanted_t *f = ctx;

	(void)value;
	(void)value_len;
	if (!f->wanted && key_len > head + 1u + ID_HEX && key[key_len - ID_HEX - 1u] == '/'
	    && !memcmp(key + key_len - ID_HEX, f->id, ID_HEX))
		f->wanted = takes(f->auth, key + head, key_len - head - 1u - ID_HEX, f->form);
}

static int form_wanted(const fzn_node_auth_t *auth, const char *id, const char *form)
{
	form_wanted_t f = { auth, id, form, 0 };

	return auth->each
	       && auth->each(auth->ctx, LOGIN_PREFIX, sizeof(LOGIN_PREFIX) - 1u, form_wanted_by, &f) && f.wanted;
}

int fzn_node_auth_secret_wanted(const fzn_node_auth_t *auth, const char *audience, size_t audience_len,
                                const uint8_t *key, size_t len)
{
	const size_t p = sizeof(FORM_PREFIX) - 1u;
	char form[FZN_AUTH_FORM_MAX + 1u];
	size_t n;

	if (!auth || !auth->get || !fzn_node_auth_secret_key(key, len))
		return 0;
	if (len <= p || memcmp(key, FORM_PREFIX, p) != 0)
		return 1;
	if (len < p + 2u + ID_HEX || (n = len - p - 1u - ID_HEX) > FZN_AUTH_FORM_MAX)
		return 0;
	memcpy(form, key + p, n);
	form[n] = '\0';
	return takes(auth, audience, audience_len, form);
}

/* THE FORM NAMED, or NULL for one this host has no check of. */
static const fzn_node_auth_form_t *form_of(const fzn_node_auth_t *auth, const char *name)
{
	size_t i;

	for (i = 0; name && auth->forms && i < auth->n_forms; i++)
		if (strcmp(auth->forms[i]->name, name) == 0)
			return auth->forms[i];
	return NULL;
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

/* WHOSE `key` IS, as a principal: `fuzznet:ROOTHEX`. 0 for one that is
 * nobody's now, which `whose` answers with zeros. */
static int key_principal(const fzn_node_auth_t *auth, const uint8_t key[FZN_PUBKEY_LEN],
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
	for (i = 0; i < FZN_PUBKEY_LEN && !root[i]; i++)
		;
	return i < FZN_PUBKEY_LEN;
}

static int nibble(uint8_t c)
{
	return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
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

static uint64_t clock_of(const fzn_node_auth_t *auth)
{
	return auth->now_ms ? auth->now_ms(auth->ctx) : 0u;
}

/* ---- wrong passwords, per principal and host asking ---- */

/* A COUNT'S NAME: the principal, the host that asked, and the verifier it
 * was checked against, so that a new password, set on any host, starts again
 * here as soon as it is carried here -- and so does one this host was not
 * sealed yet when it was asked. */
typedef struct guess_name {
	const char *principal;
	const uint8_t *asker;		   /* NULL: this host */
	uint8_t verifier[FZN_PUBKEY_LEN]; /* its hash; zeros for none known */
	int every;			   /* through every host: the lock's */
} guess_name_t;

static guess_name_t guess_named(const fzn_node_auth_t *auth, const char *principal,
                                const uint8_t *asker, const uint8_t *verifier, size_t len)
{
	guess_name_t name;

	memset(&name, 0, sizeof(name));
	name.principal = principal;
	name.asker = asker;
	if (verifier && auth->hash && auth->hash->hash
	    && auth->hash->hash(auth->hash->ctx, name.verifier, sizeof(name.verifier), verifier, len) != 1)
		memset(name.verifier, 0, sizeof(name.verifier));
	return name;
}

/* ITS SLOT: NULL where nothing is counted. One longest forgotten is emptied
 * on the way. */
static fzn_node_auth_guess_t *guess_of(const fzn_node_auth_t *auth, const guess_name_t *name)
{
	uint8_t said[FZN_AUTH_GUESS_KEY + 1u + 2u * FZN_PUBKEY_LEN + FZN_AUTH_PRINCIPAL_MAX], h[32];
	const uint8_t *by = name->asker ? name->asker : auth->self;
	const size_t len = strlen(name->principal), head = FZN_AUTH_GUESS_KEY + 1u + 2u * FZN_PUBKEY_LEN;
	const uint64_t now = clock_of(auth);
	fzn_node_auth_guess_t *g;
	uint64_t slot = 0;
	size_t i;

	if (!auth->guesses || !auth->n_guesses || !auth->now_ms || !auth->hash || !auth->hash->hash
	    || len > FZN_AUTH_PRINCIPAL_MAX)
		return NULL;
	memset(said, 0, head);
	if (auth->guess_key)
		memcpy(said, auth->guess_key, FZN_AUTH_GUESS_KEY);
	said[FZN_AUTH_GUESS_KEY] = (uint8_t)(name->every != 0);
	memcpy(said + FZN_AUTH_GUESS_KEY + 1u, name->verifier, FZN_PUBKEY_LEN);
	if (by && !name->every)
		memcpy(said + FZN_AUTH_GUESS_KEY + 1u + FZN_PUBKEY_LEN, by, FZN_PUBKEY_LEN);
	memcpy(said + head, name->principal, len);
	if (auth->hash->hash(auth->hash->ctx, h, sizeof(h), said, head + len) != 1)
		return NULL;
	for (i = 0; i < 8u; i++)
		slot = slot << 8 | h[i];
	g = &auth->guesses[slot % auth->n_guesses];
	/* FORGOTTEN after an hour, or by a clock set back. */
	if (g->wrong && (now < g->at_ms || now - g->at_ms > FZN_AUTH_WRONG_FORGET_S * 1000u))
		g->wrong = 0;
	return g;
}

/* `principal` still waits where it was asked: 1 with the refusal said. */
static int guess_waits(const fzn_node_auth_t *auth, const guess_name_t *name,
                       fzn_node_auth_verdict_t *v)
{
	const fzn_node_auth_guess_t *g = guess_of(auth, name);
	uint64_t wait, gone;

	if (!g || g->wrong < FZN_AUTH_WRONG_FREE)
		return 0;
	wait = 1000u * (g->wrong - FZN_AUTH_WRONG_FREE >= 6u
	                        ? FZN_AUTH_WAIT_MAX_S
	                        : (uint64_t)1u << (g->wrong - FZN_AUTH_WRONG_FREE));
	gone = clock_of(auth) - g->at_ms;
	if (gone >= wait)
		return 0;
	v->attributes[0] = '\0';
	(void)snprintf(v->why, sizeof(v->why), "too many wrong passwords, ask again in %llu s",
	               (unsigned long long)((wait - gone + 999u) / 1000u));
	return 1;
}

/* THE SLOT OF `principal` THROUGH EVERY HOST, its hour or its lock over
 * emptied. */
static fzn_node_auth_guess_t *lock_of(const fzn_node_auth_t *auth, const guess_name_t *name)
{
	guess_name_t every = *name;
	fzn_node_auth_guess_t *g;

	every.every = 1;
	g = guess_of(auth, &every);

	if (g && g->wrong >= FZN_AUTH_LOCK_WRONG
	    && clock_of(auth) - g->at_ms >= FZN_AUTH_LOCK_S * 1000u)
		g->wrong = 0;
	return g;
}

/* `principal` IS LOCKED HERE: 1 with the refusal said. */
static int locked_out(const fzn_node_auth_t *auth, const guess_name_t *name,
                      fzn_node_auth_verdict_t *v)
{
	const fzn_node_auth_guess_t *g = lock_of(auth, name);

	if (!g || g->wrong < FZN_AUTH_LOCK_WRONG)
		return 0;
	v->attributes[0] = '\0';
	(void)snprintf(v->why, sizeof(v->why), "locked after %u wrong passwords, ask again in %llu s",
	               FZN_AUTH_LOCK_WRONG,
	               (unsigned long long)((FZN_AUTH_LOCK_S * 1000u - (clock_of(auth) - g->at_ms) + 999u)
	                                    / 1000u));
	return 1;
}

/* ONE MORE WRONG, asked by `asker`. */
static void guess_wrong(const fzn_node_auth_t *auth, const guess_name_t *name)
{
	fzn_node_auth_guess_t *g = guess_of(auth, name);

	if (!g)
		return;
	g->wrong += g->wrong < 1000000u;
	g->at_ms = clock_of(auth);
}

/* AND THROUGH EVERY HOST, where it was checked; `real` for a principal with
 * a login, whose guesser is told of. */
static void lock_wrong(const fzn_node_auth_t *auth, const guess_name_t *name, int real)
{
	fzn_node_auth_guess_t *g = lock_of(auth, name);
	uint32_t tell = FZN_AUTH_GUESSED_TELL;

	if (!g)
		return;
	if (!g->wrong++ || g->wrong >= FZN_AUTH_LOCK_WRONG)
		g->at_ms = clock_of(auth);
	while (tell < g->wrong)
		tell *= 2u;
	if (real && auth->guessed && (g->wrong == tell || g->wrong >= FZN_AUTH_LOCK_WRONG))
		auth->guessed(auth->ctx, name->principal, g->wrong,
		              g->wrong >= FZN_AUTH_LOCK_WRONG ? FZN_AUTH_LOCK_S : 0u);
}

static void guess_forget(const fzn_node_auth_t *auth, const guess_name_t *name)
{
	fzn_node_auth_guess_t *g = guess_of(auth, name);

	if (g)
		g->wrong = 0;
}

/* WHETHER A REFUSAL CAME OF CHECKING A PASSWORD, so counts as a guess. */
static int guess_refused(const fzn_node_auth_verdict_t *v)
{
	return !v->admit && !v->busy
	       && (!strcmp(v->why, FZN_AUTH_WHY_WRONG) || !strcmp(v->why, FZN_AUTH_WHY_NOBODY)
	           || !strcmp(v->why, FZN_AUTH_WHY_UNSET) || !strcmp(v->why, FZN_AUTH_WHY_ANEW));
}

/* ---- the loop's time ---- */

/* WHAT `asker` HAS LEFT, brought up to now, with how many hosts are asking
 * in `*asking`: NULL where every question is taken. */
static fzn_node_auth_asker_t *share_of(const fzn_node_auth_t *auth, const uint8_t *asker,
                                       uint64_t now, uint64_t *asking)
{
	const uint8_t *host = asker ? asker : auth->self;
	fzn_node_auth_asker_t *a = NULL, *room;
	uint64_t gone;
	size_t i;

	if (!auth->askers || !auth->n_askers || !auth->now_ms || !host)
		return NULL;
	room = &auth->askers[0];
	*asking = 1;
	for (i = 0; i < auth->n_askers; i++) {
		fzn_node_auth_asker_t *one = &auth->askers[i];

		if (one->at_ms && !memcmp(one->host, host, FZN_PUBKEY_LEN))
			a = one;
		else if (one->at_ms && one->at_ms <= now && now - one->at_ms <= FZN_AUTH_ASKING_S * 1000u)
			(*asking)++;
		if (one->at_ms < room->at_ms)
			room = one;
	}
	if (!a) {
		a = room;
		memcpy(a->host, host, FZN_PUBKEY_LEN);
		a->left_us = (int64_t)FZN_AUTH_BURST_MS * 1000;
		a->at_ms = now;
	}
	/* A CLOCK SET BACK gives nothing and takes nothing; an hour is past
	 * any debt and keeps the sum small. */
	gone = now > a->at_ms ? now - a->at_ms : 0u;
	if (gone > 3600000u)
		gone = 3600000u;
	a->left_us += (int64_t)(gone * FZN_AUTH_SHARE_MS / *asking);
	if (a->left_us > (int64_t)FZN_AUTH_BURST_MS * 1000)
		a->left_us = (int64_t)FZN_AUTH_BURST_MS * 1000;
	a->at_ms = now;
	return a;
}

/* MAY THE QUESTION TAKE THE LOOP'S TIME: 1 with when it began, or 0 with
 * `busy` said. */
static int share_open(const fzn_node_auth_t *auth, const fzn_node_auth_question_t *q,
                      fzn_node_auth_verdict_t *v, uint64_t *began)
{
	uint64_t asking = 1;
	const fzn_node_auth_asker_t *a;

	*began = clock_of(auth);
	a = share_of(auth, q->asker, *began, &asking);
	if (!a || a->left_us > 0)
		return 1;
	v->attributes[0] = v->why[0] = '\0';
	v->busy = 1u + (uint32_t)((uint64_t)-a->left_us * asking / (FZN_AUTH_SHARE_MS * 1000u));
	return 0;
}

/* WHAT IT TOOK, spent. */
static void share_spend(const fzn_node_auth_t *auth, const fzn_node_auth_question_t *q,
                        uint64_t began)
{
	const uint64_t now = clock_of(auth), took = now > began ? now - began : 0u;
	uint64_t asking = 1;
	fzn_node_auth_asker_t *a = share_of(auth, q->asker, now, &asking);

	/* A CLOCK STEPPED FORWARD under a check is not a minute's work. */
	if (a)
		a->left_us -= (int64_t)(took > 5000u ? 5000u : took) * 1000;
}

/* WHETHER `principal`'s source is fuzznet's own, so no outside one's. */
static int ours(const char *principal)
{
	return !strncmp(principal, "login:", 6u) || !strncmp(principal, "fuzznet:", 8u)
	       || !strncmp(principal, "local:", 6u);
}

static void put_print(char out[2u * FZN_PUBKEY_LEN + 1u], const uint8_t print[FZN_PUBKEY_LEN])
{
	static const char hex[] = "0123456789abcdef";
	size_t i;

	for (i = 0; i < FZN_PUBKEY_LEN; i++) {
		out[2u * i] = hex[print[i] >> 4];
		out[2u * i + 1u] = hex[print[i] & 15u];
	}
	out[2u * FZN_PUBKEY_LEN] = '\0';
}

static size_t certificate_key(const uint8_t print[FZN_PUBKEY_LEN], char key[KEY_MAX + 1u])
{
	char hex[2u * FZN_PUBKEY_LEN + 1u];

	put_print(hex, print);
	return (size_t)snprintf(key, KEY_MAX + 1u, CERTIFICATE_PREFIX "%.*s", (int)ID_HEX, hex);
}

/* A CERTIFICATE'S ROW, `SHA256 PRINCIPAL [LABEL]`: 1, or 0 for one out of
 * shape, which is nobody's certificate. */
static int certificate_read(const uint8_t *value, size_t len, uint8_t print[FZN_PUBKEY_LEN],
                            char principal[FZN_AUTH_PRINCIPAL_MAX + 1u],
                            char label[FZN_AUTH_LABEL_MAX + 1u])
{
	const size_t hex = 2u * FZN_PUBKEY_LEN;
	char rest[FZN_AUTH_ATTRIBUTES_MAX + 1u];

	if (len < hex + 2u || value[hex] != ' ' || !hex_key(value, hex, print)
	    || !row_read(value + hex + 1u, len - hex - 1u, principal, rest)
	    || strlen(rest) > FZN_AUTH_LABEL_MAX)
		return 0;
	memcpy(label, rest, strlen(rest) + 1u);
	return 1;
}

/* WHOSE THE CERTIFICATE IS: its principal, or 0 with the refusal said. */
static int certificate_holder(const fzn_node_auth_t *auth, const uint8_t print[FZN_PUBKEY_LEN],
                              fzn_node_auth_verdict_t *v)
{
	uint8_t value[FZN_SETTING_VALUE_MAX], held[FZN_PUBKEY_LEN];
	char key[KEY_MAX + 1u], label[FZN_AUTH_LABEL_MAX + 1u], hex[2u * FZN_PUBKEY_LEN + 1u];
	size_t len = 0;

	if (auth->get(auth->ctx, key, certificate_key(print, key), value, &len)
	    && certificate_read(value, len, held, v->principal, label)
	    && memcmp(held, print, sizeof(held)) == 0)
		return 1;
	v->principal[0] = '\0';
	put_print(hex, print);
	(void)snprintf(v->why, sizeof(v->why), "nobody's certificate, sha256 %.16s", hex);
	return 0;
}

/* A PASSWORD CHECKED, shown or by its answer to a challenge, at one cost
 * whatever comes of it: `verifier` NULL for a name with none, `why` then the
 * refusal. A CHALLENGE is checked by `secret`, its form's, NULL for none; the
 * verifier still names the counts, so one password has one count however it
 * is guessed at. 1 when right, else `v` says why not, or `busy`. */
static int password_right(const fzn_node_auth_t *auth, const fzn_node_auth_question_t *q,
                          const uint8_t *verifier, size_t len, const fzn_node_auth_form_t *form,
                          const uint8_t *secret, const char *why, int real, fzn_node_auth_verdict_t *v)
{
	static const uint8_t NOBODYS[FZN_AUTH_FORM_SECRET_MAX];
	const guess_name_t name = guess_named(auth, v->principal, q->guesser ? q->guesser : q->asker, verifier, len);
	uint64_t began;
	int right;

	if (locked_out(auth, &name, v) || guess_waits(auth, &name, v) || !share_open(auth, q, v, &began))
		return 0;
	if (form) {
		right = form->check(secret ? secret : NOBODYS, q->challenge, q->credential, v->proof) && secret;
		v->proof_len = right ? form->proof_len : 0u;
		if (!right)
			fzn_wipe(v->proof, sizeof(v->proof));
	} else {
		right = auth->verifier_check
		        && auth->verifier_check(auth->ctx, verifier, len, q->credential, q->credential_len)
		        && verifier;
	}
	share_spend(auth, q, began);
	if (right) {
		guess_forget(auth, &name);
		return 1;
	}
	v->attributes[0] = '\0';
	refuse(v, why);
	guess_wrong(auth, &name);
	lock_wrong(auth, &name, real);
	return 0;
}

/* WHAT `key` HOLDS HERE, opened: 1, or 0 for nothing or one taken away. */
static int secret_here(const fzn_node_auth_t *auth, const char *key, size_t key_len, uint8_t *value,
                       size_t *len)
{
	*len = 0;
	return key_len
	       && (auth->here ? auth->here(auth->ctx, key, key_len, value, len)
	                      : auth->get(auth->ctx, key, key_len, value, len))
	       && !(*len == 1u && value[0] == '-');
}

/* A PRINCIPAL WITH A LOGIN, its password checked by what is kept here. */
static int kept_right(const fzn_node_auth_t *auth, const fzn_node_auth_question_t *q,
                      const fzn_node_auth_form_t *form, fzn_node_auth_verdict_t *v)
{
	uint8_t verifier[FZN_SETTING_VALUE_MAX], hex[FZN_SETTING_VALUE_MAX], secret[FZN_AUTH_FORM_SECRET_MAX];
	size_t len = 0, hex_len = 0, i, key_len;
	char key[KEY_MAX + 1u];
	int set, has = 0, right;

	key_len = password_key(auth, v->principal, strlen(v->principal), key);
	set = secret_here(auth, key, key_len, verifier, &len);
	if (form) {
		char id[ID_HEX + 1u];

		has = key_len != 0;
		if (has) {
			memcpy(id, key + sizeof(PASSWORD_PREFIX) - 1u, ID_HEX);
			id[ID_HEX] = '\0';
			key_len = form_key(form->name, id, key);
		}
		has = has && secret_here(auth, key, key_len, hex, &hex_len) && hex_len == 2u * form->secret_len
		      && form->secret_len <= sizeof(secret);
		for (i = 0; has && i < form->secret_len; i++) {
			const int hi = nibble(hex[2u * i]), lo = nibble(hex[2u * i + 1u]);

			has = hi >= 0 && lo >= 0;
			secret[i] = (uint8_t)(has ? hi << 4 | lo : 0);
		}
	}
	/* ON ITS WAY HERE, sec 1756: not this host's to say, and no guess. */
	if ((!set || (form && !has)) && auth->elsewhere && key_len && auth->elsewhere(auth->ctx, key, key_len)) {
		fzn_wipe(verifier, sizeof(verifier));
		v->attributes[0] = '\0';
		refuse(v, FZN_AUTH_WHY_UNSEALED);
		return 0;
	}
	right = password_right(auth, q, set ? verifier : NULL, set ? len : 0u, form, has ? secret : NULL,
	                       !set                ? FZN_AUTH_WHY_UNSET
	                       : form && !has      ? FZN_AUTH_WHY_ANEW
	                                           : FZN_AUTH_WHY_WRONG,
	                       1, v);
	fzn_wipe(verifier, sizeof(verifier));
	fzn_wipe(secret, sizeof(secret));
	fzn_wipe(hex, sizeof(hex));
	return right;
}

static void decide_kept(const fzn_node_auth_t *auth, const fzn_node_auth_question_t *q,
                        fzn_node_auth_verdict_t *v)
{
	size_t a_len = strlen(q->audience), p_len, value_len = 0, key_len;
	uint8_t value[FZN_SETTING_VALUE_MAX];
	char key[KEY_MAX + 1u], principal[FZN_AUTH_PRINCIPAL_MAX + 1u];
	const int shown = strcmp(q->method, "password") == 0, answered = strcmp(q->method, "challenge") == 0;
	int password = shown || answered, chained = 0, keyed = !password;
	const fzn_node_auth_form_t *form = NULL;
	uint8_t k[FZN_PUBKEY_LEN];

	/* THE AUDIENCE'S WORD, the same for every name. */
	if (answered) {
		form = form_of(auth, q->form);
		if (!form || q->challenge_len != form->challenge_len || q->credential_len != form->answer_len
		    || !takes(auth, q->audience, a_len, form->name)) {
			(void)snprintf(v->principal, sizeof(v->principal), "%s", q->principal);
			(void)snprintf(v->why, sizeof(v->why), "%s takes no %s answer", q->audience, q->form);
			return;
		}
	}
	if (password) {
		(void)snprintf(v->principal, sizeof(v->principal), "%s", q->principal);
	} else {
		if (q->credential_len != FZN_PUBKEY_LEN) {
			refuse(v, "a key is 32 bytes, and so is a certificate's SHA-256");
			return;
		}
		memcpy(k, q->credential, sizeof(k));
		/* A CERTIFICATE IS ITS HOLDER'S, stage 4: a `login:` user's,
		 * decided by their login; or a fuzznet key's, decided as that
		 * key -- by the chain, and so refused once it is revoked. */
		if (strcmp(q->method, "certificate") == 0) {
			uint8_t print[FZN_PUBKEY_LEN];

			memcpy(print, k, sizeof(print));
			if (!certificate_holder(auth, print, v))
				return;
			keyed = !strncmp(v->principal, "fuzznet:", 8u)
			        && hex_key((const uint8_t *)v->principal + 8, strlen(v->principal) - 8u, k);
		}
	}
	if (keyed) {
		/* NOBODY'S, sec 2223: whatever was granted to the key itself, or it
		 * would be let in after its person's other hosts took it back. */
		if (!key_principal(auth, k, v->principal)) {
			refuse(v, "that key is nobody's now");
			return;
		}
		/* NOT HEARD YET, sec 2331: a key let in here now may be a stolen phone's. */
		if (auth->unheard && auth->unheard(auth->ctx)) {
			refuse(v, FZN_AUTH_WHY_UNHEARD);
			return;
		}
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
		 * plugged one in, and only for a principal of its own source:
		 * `login:alice` taken away here is nobody else's to admit. */
		if (shown && auth->outside && !ours(q->principal)) {
			fzn_node_auth_verdict_t got;
			uint64_t began;
			int known;

			if (!share_open(auth, q, v, &began))
				return;
			memset(&got, 0, sizeof(got));
			known = auth->outside(auth->ctx, q, &got);
			share_spend(auth, q, began);
			if (known) {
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
		if (password)
			(void)password_right(auth, q, NULL, 0, form, NULL, FZN_AUTH_WHY_NOBODY, 0, v);
		else
			refuse(v, FZN_AUTH_WHY_NOBODY);
		return;
	}
	(void)snprintf(v->source, sizeof(v->source), chained ? "chain" : "kept");
	if (!password) {
		/* A KEY IS ITS OWN PROOF: whoever asks has checked the key
		 * presented it (the TLS that ended on its host, sec 1737). */
		v->admit = 1;
		return;
	}
	if (!kept_right(auth, q, form, v))
		return;
	v->admit = 1;
}

static int next_word_at(const uint8_t **at, size_t *left, const uint8_t **w, size_t *n)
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

static int question_ok(const fzn_node_auth_t *auth, const fzn_node_auth_question_t *q)
{
	if (!auth || !auth->get || !q || !q->audience || !q->method || !q->principal
	    || (!q->credential && q->credential_len)
	    || !fzn_node_auth_audience_ok(q->audience, strlen(q->audience)))
		return 0;
	if (strcmp(q->method, "password") == 0)
		return fzn_node_auth_principal_ok(q->principal, strlen(q->principal));
	if (strcmp(q->method, "challenge") == 0)
		return fzn_node_auth_principal_ok(q->principal, strlen(q->principal)) && q->form && q->challenge
		       && word_ok(q->form, strlen(q->form), FZN_AUTH_FORM_MAX) && q->credential;
	return strcmp(q->method, "key") == 0 || strcmp(q->method, "certificate") == 0;
}

/* WHETHER A PASSWORD PROVES IT, shown or not: its authorities' to check. */
static int by_password(const fzn_node_auth_question_t *q)
{
	return strcmp(q->method, "password") == 0 || strcmp(q->method, "challenge") == 0;
}

static void decide_local(const fzn_node_auth_t *auth, const fzn_node_auth_question_t *q,
                         fzn_node_auth_verdict_t *v)
{
	memset(v, 0, sizeof(*v));
	(void)snprintf(v->audience, sizeof(v->audience), "%s", q->audience);
	if (auth->self)
		memcpy(v->decider, auth->self, FZN_PUBKEY_LEN);
	decide_kept(auth, q, v);
}

int fzn_node_auth_decide_here(const fzn_node_auth_t *auth, const fzn_node_auth_question_t *q,
                              fzn_node_auth_verdict_t *v)
{
	if (!question_ok(auth, q) || !v)
		return 0;
	decide_local(auth, q, v);
	if (auth->decided)
		auth->decided(auth->ctx, v);
	return 1;
}

#define DECIDERS_MAX 64u
#define OFFLINE_DEFAULT_S 86400u
#define OFFLINE_MAX_S 315360000u

/* `*n` where this host decides itself, apart from a group with no hosts. */
#define LOCAL ((size_t)-1)

/* WHETHER `auth/decide` SAYS ANYTHING here. */
static int told_where(const fzn_node_auth_t *auth)
{
	static const char KEY[] = "auth/decide";
	uint8_t value[FZN_SETTING_VALUE_MAX];
	size_t len = 0;

	return auth->here && auth->here(auth->ctx, KEY, sizeof(KEY) - 1u, value, &len);
}

/* `auth/decide` read: the hosts and k, or LOCAL. 1, or 0 for
 * a value out of shape -- refused, never read as local, so a typo does
 * not quietly move where logins are decided. */
static int deciders_of(const fzn_node_auth_t *auth, const char *audience, int password,
                       uint8_t hosts[DECIDERS_MAX][FZN_PUBKEY_LEN], size_t *n, size_t *k)
{
	static const char KEY[] = "auth/decide";
	uint8_t value[FZN_SETTING_VALUE_MAX];
	const uint8_t *at = value, *w;
	size_t len = 0, left, wn;
	int group = 0;

	*n = LOCAL;
	*k = 1;
	if (!auth->here || !auth->here(auth->ctx, KEY, sizeof(KEY) - 1u, value, &len)) {
		size_t i, some;

		/* NOTHING SAID: a password is its authorities' to check. */
		if (!password || !auth->authorities)
			return 1;
		some = auth->authorities(auth->ctx, audience, strlen(audience), 0, hosts, DECIDERS_MAX);
		for (i = 0; i < some && i < DECIDERS_MAX; i++)
			if (auth->self && !memcmp(hosts[i], auth->self, FZN_PUBKEY_LEN))
				return 1;
		if (some && some <= DECIDERS_MAX)
			*n = some;
		return 1;
	}
	if (len == 5u && !memcmp(value, "local", 5u))
		return 1;
	*n = 0;
	left = len;
	while (next_word_at(&at, &left, &w, &wn)) {
		size_t had;

		/* A GROUP'S HOSTS, the one word before k: a setting's value has
		 * room for three keys. */
		if (wn > 6u && !memcmp(w, "group=", 6u) && !*n && !group) {
			if (!auth->group_hosts)
				return 0;
			group = 1;
			*n = auth->group_hosts(auth->ctx, (const char *)w + 6, wn - 6u, hosts,
			                       DECIDERS_MAX);
			if (*n > DECIDERS_MAX)
				return 0;
			continue;
		}
		if (wn > 2u && wn <= 4u && w[0] == 'k' && w[1] == '=') {
			size_t i, kk = 0;

			for (i = 2; i < wn; i++) {
				if (w[i] < '0' || w[i] > '9')
					return 0;
				kk = kk * 10u + (size_t)(w[i] - '0');
			}
			if (!kk || left)
				return 0;
			*k = kk;
			break;
		}
		if (group || *n == DECIDERS_MAX || !hex_key(w, wn, hosts[*n]))
			return 0;
		/* ONE HOST IS ONE VOICE, however often it is named. */
		for (had = 0; had < *n; had++)
			if (memcmp(hosts[had], hosts[*n], FZN_PUBKEY_LEN) == 0)
				return 0;
		(*n)++;
	}
	return group || (*n && *k <= *n);
}

/* `auth/offline` in seconds, read by the parser that checked it. */
static uint64_t offline_s(const fzn_node_auth_t *auth)
{
	static const char KEY[] = "auth/offline";
	uint8_t value[FZN_SETTING_VALUE_MAX];
	uint64_t seconds = OFFLINE_DEFAULT_S;
	size_t len = 0;

	if (auth->get(auth->ctx, KEY, sizeof(KEY) - 1u, value, &len)
	    && !fzn_schema_duration(value, len, 0u, OFFLINE_MAX_S, &seconds))
		seconds = OFFLINE_DEFAULT_S;
	return seconds;
}

/* A REFUSAL THAT DECIDED NOTHING: the question's principal, this host, and
 * why -- no login read, and no password hashed to answer no. */
static void refuse_unasked(const fzn_node_auth_t *auth, const fzn_node_auth_question_t *q,
                           fzn_node_auth_verdict_t *v)
{
	memset(v, 0, sizeof(*v));
	(void)snprintf(v->audience, sizeof(v->audience), "%s", q->audience);
	if (auth->self)
		memcpy(v->decider, auth->self, FZN_PUBKEY_LEN);
	if (by_password(q))
		(void)snprintf(v->principal, sizeof(v->principal), "%s", q->principal);
	else if (strcmp(q->method, "key") == 0 && q->credential_len == FZN_PUBKEY_LEN)
		key_principal(auth, q->credential, v->principal);
}

/* THE ORDER THEY ARE ASKED IN, sec 1750: by the hash of each host with the
 * principal, so every host asks about one person in the same order, and
 * about all of them spread over the deciders. This host has its place as
 * any: deciding here first would cost no call, and would keep each host's
 * guesses from the rest. Listed order where no hash is to be had. */
static void in_turn(const fzn_node_auth_t *auth, const char *principal,
                    uint8_t hosts[DECIDERS_MAX][FZN_PUBKEY_LEN], size_t n)
{
	uint8_t weight[DECIDERS_MAX][32], said[FZN_PUBKEY_LEN + FZN_AUTH_PRINCIPAL_MAX];
	const size_t len = strlen(principal);
	size_t i, j;

	if (!auth->hash || !auth->hash->hash)
		return;
	for (i = 0; i < n; i++) {
		uint8_t w[32], host[FZN_PUBKEY_LEN];

		memcpy(host, hosts[i], sizeof(host));
		memcpy(said, host, sizeof(host));
		memcpy(said + sizeof(host), principal, len);
		if (auth->hash->hash(auth->hash->ctx, w, sizeof(w), said, sizeof(host) + len) != 1)
			return;
		for (j = i; j && memcmp(w, weight[j - 1u], sizeof(w)) < 0; j--) {
			memcpy(weight[j], weight[j - 1u], sizeof(w));
			memcpy(hosts[j], hosts[j - 1u], sizeof(host));
		}
		memcpy(weight[j], w, sizeof(w));
		memcpy(hosts[j], host, sizeof(host));
	}
}

static int parse_question(const uint8_t *at, size_t left, fzn_node_auth_asked_t *a);
static size_t say_verdict(const fzn_node_auth_verdict_t *v, int challenged, char *reply, size_t cap);
#define ASK_USAGE \
	"malformed ask login AUDIENCE password PRINCIPAL PASSWORD, or " \
	"ask login AUDIENCE challenge PRINCIPAL FORM CHALLENGE ANSWER, or " \
	"ask login AUDIENCE key KEYHEX, or " \
	"ask login AUDIENCE certificate SHA256\n"

/* A RELAYED DECISION A STEP AT A TIME, sec 2050: the deciders asked in
 * turn, each answer taken as it comes, so a caller with a loop to keep
 * serving can ask each one without waiting for it in place. */
struct relaying {
	uint8_t hosts[DECIDERS_MAX][FZN_PUBKEY_LEN];
	/* `admits` THOSE THAT ADMIT THE SAME PRINCIPAL WITH THE SAME ATTRIBUTES,
	 * the most there are of one kind, and `apart` the other admits (sec
	 * 2223): k voices are for one answer, or one decider in a thief's hands
	 * would say who the rest had let in. `voice` is what each admitted. */
	size_t n, k, i, admits, apart, refusals, answered;
	uint8_t voice[DECIDERS_MAX][32];
	int password, can_check, counted, wrong, ended, over;
	fzn_cap_id_t may_answer;
	guess_name_t name;
	fzn_node_auth_verdict_t first_admit, first_refuse, first_busy;
	/* WHERE THE VERDICT GOES: the caller's, which `name` reads its principal from. */
	fzn_node_auth_verdict_t *v;
};

/* BEGUN: the question refused as nobody's yet, and who must wait here told
 * so without a decider's call. `r->over` where that is the verdict. */
static void relaying_begin(const fzn_node_auth_t *auth, const fzn_node_auth_question_t *q, struct relaying *r,
                           fzn_node_auth_verdict_t *v)
{
	r->v = v;
	r->i = r->admits = r->apart = r->refusals = r->answered = 0;
	r->counted = r->wrong = r->ended = r->over = 0;
	r->password = by_password(q);
	refuse_unasked(auth, q, v);
	/* WHO MUST WAIT HERE costs no decider a call. */
	r->name = guess_named(auth, v->principal, q->guesser ? q->guesser : q->asker, NULL, 0);
	if (r->password && guess_waits(auth, &r->name, v)) {
		r->over = 1;
		return;
	}
	in_turn(auth, v->principal, r->hosts, r->n);
	r->can_check = auth->holds && auth->answer_capability
	               && auth->answer_capability(auth->ctx, q->audience, strlen(q->audience), &r->may_answer);
	memset(&r->first_admit, 0, sizeof(r->first_admit));
	memset(&r->first_refuse, 0, sizeof(r->first_refuse));
	memset(&r->first_busy, 0, sizeof(r->first_busy));
}

/* AN ADMIT AMONG THE OTHERS: counted with those that say the same. */
static void relaying_admit(const fzn_node_auth_t *auth, struct relaying *r, const fzn_node_auth_verdict_t *got)
{
	uint8_t said[FZN_AUTH_PRINCIPAL_MAX + 1u + FZN_AUTH_ATTRIBUTES_MAX];
	const size_t voices = r->admits + r->apart, p_len = strlen(got->principal), a_len = strlen(got->attributes);
	size_t i, same = 1;

	memcpy(said, got->principal, p_len + 1u);
	memcpy(said + p_len + 1u, got->attributes, a_len);
	if (voices >= DECIDERS_MAX || !auth->hash || !auth->hash->hash
	    || auth->hash->hash(auth->hash->ctx, r->voice[voices], sizeof(r->voice[0]), said, p_len + 1u + a_len) != 1)
		return;
	for (i = 0; i < voices; i++)
		same += memcmp(r->voice[i], r->voice[voices], sizeof(r->voice[0])) == 0;
	if (same > r->admits) {
		/* THE FIRST TO SAY IT stays the one that decided. */
		if (!r->admits || strcmp(r->first_admit.principal, got->principal) != 0
		    || strcmp(r->first_admit.attributes, got->attributes) != 0)
			r->first_admit = *got;
		r->admits = same;
	}
	r->apart = voices + 1u - r->admits;
}

/* ONE DECIDER'S VERDICT COUNTED, this host's own or one relayed. */
static void relaying_count(const fzn_node_auth_t *auth, struct relaying *r, const fzn_node_auth_verdict_t *got)
{
	/* IT CANNOT SAY YET, secs 1756 and 2331: as though it had not answered. */
	if (!got->admit && (strcmp(got->why, FZN_AUTH_WHY_UNSEALED) == 0 || strcmp(got->why, FZN_AUTH_WHY_UNHEARD) == 0))
		return;
	if (got->busy) {
		if (!r->first_busy.busy || got->busy < r->first_busy.busy)
			r->first_busy = *got;
		return;
	}
	r->answered++;
	if (got->admit) {
		relaying_admit(auth, r, got);
	} else {
		if (!r->refusals++)
			r->first_refuse = *got;
		/* THE SAME VERIFIER EVERYWHERE: none would say otherwise. */
		if (r->password && guess_refused(got)) {
			r->first_refuse = *got;
			r->ended = 1;
		}
	}
}

/* THE NEXT DECIDER TO ASK ANOTHER HOST OF, into `host`: 1. 0 once no more is
 * to be asked -- this host's own verdict and those that may not answer are
 * counted on the way, as they cost no call. */
static int relaying_next(const fzn_node_auth_t *auth, const fzn_node_auth_question_t *q, struct relaying *r,
                         uint8_t host[FZN_PUBKEY_LEN])
{
	fzn_node_auth_verdict_t got;

	for (; !r->over && r->i < r->n && r->admits < r->k && r->refusals + r->apart <= r->n - r->k && !r->ended;
	     r->i++) {
		if (auth->self && !memcmp(r->hosts[r->i], auth->self, FZN_PUBKEY_LEN)) {
			decide_local(auth, q, &got);
			r->counted = guess_refused(&got);
			relaying_count(auth, r, &got);
		} else if (!r->can_check || !auth->holds(auth->ctx, r->hosts[r->i], &r->may_answer)) {
			/* PROPERTY 5, BEFORE ASKING: the question carries the
			 * password, so a host that may not answer is not sent it. */
			refuse_unasked(auth, q, &got);
			memcpy(got.decider, r->hosts[r->i], FZN_PUBKEY_LEN);
			(void)snprintf(got.why, sizeof(got.why), "the host may not answer for %s", q->audience);
			if (!r->refusals++)
				r->first_refuse = got;
		} else {
			memcpy(host, r->hosts[r->i], FZN_PUBKEY_LEN);
			return 1;
		}
	}
	fzn_wipe(&got, sizeof(got));
	return 0;
}

/* WHAT THE DECIDER `relaying_next` NAMED SAID: its verdict, or NULL where it
 * did not answer. */
static void relaying_took(const fzn_node_auth_t *auth, const fzn_node_auth_question_t *q, struct relaying *r,
                          const fzn_node_auth_verdict_t *said)
{
	fzn_node_auth_verdict_t got;

	if (said) {
		got = *said;
		memcpy(got.decider, r->hosts[r->i], FZN_PUBKEY_LEN);
		(void)snprintf(got.audience, sizeof(got.audience), "%s", q->audience);
		if (!got.principal[0])
			(void)snprintf(got.principal, sizeof(got.principal), "%s", q->principal);
		/* NOT WHERE THE DECIDER HAS NO PASSWORD: one just made an
		 * authority may not be sealed it yet, and who typed the right
		 * one would be kept waiting here after it was. */
		r->wrong |= guess_refused(&got) && strcmp(got.why, FZN_AUTH_WHY_UNSET) != 0
		            && strcmp(got.why, FZN_AUTH_WHY_ANEW) != 0;
		relaying_count(auth, r, &got);
		fzn_wipe(&got, sizeof(got));
	}
	r->i++;
}

/* THE VERDICT, every decider that was to be asked having been. */
static void relaying_end(const fzn_node_auth_t *auth, const fzn_node_auth_question_t *q, struct relaying *r)
{
	fzn_node_auth_verdict_t *const v = r->v;

	if (r->over)
		return;
	r->over = 1;
	/* HEARD ONLY WHEN K ANSWERED: one answer of a needed two, or this
	 * host's own, says nothing of a login the rest have withdrawn. */
	if (r->answered >= r->k && auth->heard_ms && auth->now_ms)
		*auth->heard_ms = auth->now_ms(auth->ctx);
	if (r->admits >= r->k) {
		if (r->password)
			guess_forget(auth, &r->name);
		*v = r->first_admit;
		return;
	}
	/* COUNTED HERE TOO, once a question, so the next is refused without a
	 * call; `decide_local` has counted its own, and the lock is the
	 * deciders'. */
	if (r->wrong && !r->counted && r->password)
		guess_wrong(auth, &r->name);
	/* A REFUSAL STANDS over this host's own copy: whoever refused may hold
	 * the withdrawal this host has not been carried yet. */
	if (r->refusals) {
		*v = r->first_refuse;
		return;
	}
	if (r->first_busy.busy) {
		*v = r->first_busy;
		return;
	}
	/* LET IN AS TWO, or with two sets of attributes: which is right is not
	 * this host's to choose, nor its own copy's to say. */
	if (r->apart) {
		refuse_unasked(auth, q, v);
		(void)snprintf(v->why, sizeof(v->why), "the deciders do not agree");
		return;
	}
	/* FEWER THAN K ANSWERED: this host's own copy, within the bound. */
	if (auth->heard_ms && auth->now_ms && *auth->heard_ms) {
		uint64_t now = auth->now_ms(auth->ctx), bound = offline_s(auth) * 1000u;

		if (bound && now >= *auth->heard_ms && now - *auth->heard_ms <= bound) {
			decide_local(auth, q, v);
			/* NO PASSWORD HERE, where this host is no authority: what
			 * failed is reaching one, whoever was asked about. */
			if (!guess_refused(v) || !strcmp(v->why, FZN_AUTH_WHY_WRONG))
				return;
		}
	}
	refuse_unasked(auth, q, v);
	(void)snprintf(v->why, sizeof(v->why), "too few deciders answered (%zu of %zu, %zu needed)", r->answered,
	               r->n, r->k);
}

/* `principal`'s LOGIN TO `audience` AS KEPT, with what it carries: 1, or 0. */
static int login_kept(const fzn_node_auth_t *auth, const char *audience, const char *principal,
                      char attributes[FZN_AUTH_ATTRIBUTES_MAX + 1u])
{
	uint8_t value[FZN_SETTING_VALUE_MAX];
	char key[KEY_MAX + 1u], kept[FZN_AUTH_PRINCIPAL_MAX + 1u];
	size_t key_len, value_len = 0;

	return auth && auth->get && audience && principal
	       && (key_len = login_key(auth, audience, strlen(audience), principal, strlen(principal), key)) != 0u
	       && auth->get(auth->ctx, key, key_len, value, &value_len) && row_read(value, value_len, kept, attributes)
	       && !strcmp(kept, principal);
}

int fzn_node_auth_stands(const fzn_node_auth_t *auth, const char *audience, const char *principal)
{
	char attributes[FZN_AUTH_ATTRIBUTES_MAX + 1u];

	return login_kept(auth, audience, principal, attributes);
}

void fzn_node_auth_attributes(const fzn_node_auth_t *auth, const char *audience, const char *principal,
                              char out[FZN_AUTH_ATTRIBUTES_MAX + 1u])
{
	if (!login_kept(auth, audience, principal, out))
		out[0] = '\0';
}

int fzn_node_auth_key_stands(const fzn_node_auth_t *auth, const char *audience, const uint8_t key[FZN_PUBKEY_LEN],
                             const char *principal)
{
	fzn_node_auth_question_t q;
	fzn_node_auth_verdict_t v;

	if (!auth || !audience || !key || !principal)
		return 0;
	memset(&q, 0, sizeof(q));
	q.audience = audience;
	q.principal = "";
	q.method = "key";
	q.credential = key;
	q.credential_len = FZN_PUBKEY_LEN;
	if (!question_ok(auth, &q))
		return 0;
	decide_local(auth, &q, &v);
	return v.admit && !strcmp(v.principal, principal);
}

static size_t mark_key(const fzn_node_auth_t *auth, const char *principal, size_t len, char key[KEY_MAX + 1u])
{
	char id[ID_HEX + 1u];
	int n;

	if (!principal_id(auth, principal, len, id))
		return 0;
	n = snprintf(key, KEY_MAX + 1u, MARK_PREFIX "%s", id);
	return n > 0 && (size_t)n <= KEY_MAX ? (size_t)n : 0u;
}

void fzn_node_auth_password_mark(const fzn_node_auth_t *auth, const char *principal, char out[FZN_AUTH_MARK_LEN + 1u])
{
	uint8_t value[FZN_SETTING_VALUE_MAX];
	char key[KEY_MAX + 1u];
	size_t key_len, len = 0;

	out[0] = '\0';
	if (!auth || !auth->get || !principal || !(key_len = mark_key(auth, principal, strlen(principal), key))
	    || !auth->get(auth->ctx, key, key_len, value, &len) || len > FZN_AUTH_MARK_LEN)
		return;
	memcpy(out, value, len);
	out[len] = '\0';
}

/* MARKED ANEW for `verifier`, or as none kept: NULL, or why not. Said before the
 * password itself changes, so one that could not be told of changes nothing. */
static const char *password_marked(const fzn_node_auth_t *auth, const char *principal, size_t len,
                                   const char *verifier, size_t v_len, int brief)
{
	static const char hex[] = "0123456789abcdef";
	char key[KEY_MAX + 1u], mark[FZN_AUTH_MARK_LEN + 1u] = "none";
	const size_t key_len = mark_key(auth, principal, len, key);
	uint8_t h[32];
	size_t i;

	if (!key_len || !auth->put)
		return "this host keeps no logins";
	if (verifier) {
		if (auth->hash->hash(auth->hash->ctx, h, sizeof(h), (const uint8_t *)verifier, v_len) != 1)
			return "the password could not be marked";
		for (i = 0; i < FZN_AUTH_MARK_LEN / 2u; i++) {
			mark[2u * i] = hex[h[i] >> 4];
			mark[2u * i + 1u] = hex[h[i] & 15u];
		}
		mark[FZN_AUTH_MARK_LEN] = '\0';
		if (auth->by_grant || brief)
			mark[0] = auth->by_grant ? 'p' : 's';
	}
	return auth->put(auth->ctx, key, key_len, 1, (const uint8_t *)mark, strlen(mark));
}

int fzn_node_auth_relays(const fzn_node_auth_t *auth, const uint8_t *line, size_t len)
{
	uint8_t hosts[DECIDERS_MAX][FZN_PUBKEY_LEN];
	char audience[FZN_AUTH_AUDIENCE_MAX + 1u], principal[FZN_AUTH_PRINCIPAL_MAX + 1u], key[KEY_MAX + 1u];
	size_t n = LOCAL, k = 1, w_len, m_len, p_len = 0, key_len;
	const uint8_t *w, *m;
	int password;

	if (!auth || !auth->here || !line || !next_word_at(&line, &len, &w, &w_len)
	    || !fzn_node_auth_audience_ok((const char *)w, w_len)
	    || !next_word_at(&line, &len, &m, &m_len))
		return 0;
	memcpy(audience, w, w_len);
	audience[w_len] = '\0';
	password = (m_len == 8u && !memcmp(m, "password", 8u)) || (m_len == 9u && !memcmp(m, "challenge", 9u));
	if (!deciders_of(auth, audience, password, hosts, &n, &k))
		return 0;
	if (n != LOCAL)
		return 1;
	/* AN AUTHORITY NOT SEALED THIS PASSWORD YET asks another, sec 1756. */
	return password && auth->elsewhere && auth->authorities && !told_where(auth)
	       && next_word_at(&line, &len, &w, &w_len)
	       && fzn_unescape(w, w_len, (uint8_t *)principal, FZN_AUTH_PRINCIPAL_MAX, &p_len)
	       && (key_len = password_key(auth, principal, p_len, key)) != 0
	       && auth->elsewhere(auth->ctx, key, key_len);
}

int fzn_node_auth_secret_key(const uint8_t *key, size_t len)
{
	const size_t p = sizeof(PASSWORD_PREFIX) - 1u, f = sizeof(FORM_PREFIX) - 1u;

	return key && ((len >= p && !memcmp(key, PASSWORD_PREFIX, p)) || (len >= f && !memcmp(key, FORM_PREFIX, f)));
}

/* A DECISION UNDER WAY, sec 2050: the question, kept for as long as its
 * deciders are asked, and where the asking has got to. */
struct fzn_node_auth_deciding {
	const fzn_node_auth_t *auth;
	/* The question's words, for one begun from `ask login`'s line. */
	fzn_node_auth_asked_t asked;
	const fzn_node_auth_question_t *q;
	/* Read as a question; a challenge's verdict carries its proof. */
	int ok, challenged;
	/* ASKING OTHER HOSTS, and decided. */
	int relaying, decided;
	struct relaying r;
	fzn_node_auth_verdict_t v;
};

/* BEGUN: decided at once where nothing is asked of another host. */
static void deciding_start(fzn_node_auth_deciding_t *d)
{
	const fzn_node_auth_t *const auth = d->auth;
	const fzn_node_auth_question_t *const q = d->q;
	struct relaying *const r = &d->r;
	fzn_node_auth_verdict_t *const v = &d->v;

	r->n = 0;
	r->k = 1;
	if (!deciders_of(auth, q->audience, by_password(q), r->hosts, &r->n, &r->k)) {
		refuse_unasked(auth, q, v);
		(void)snprintf(v->why, sizeof(v->why), "auth/decide is out of shape");
	} else if (r->k > r->n && r->n != LOCAL) {
		/* A GROUP THAT LOST HOSTS, or never had them: never read as
		 * a smaller k. */
		refuse_unasked(auth, q, v);
		(void)snprintf(v->why, sizeof(v->why), "auth/decide names %zu deciders and needs %zu", r->n, r->k);
	} else if (r->n != LOCAL) {
		relaying_begin(auth, q, r, v);
		d->relaying = 1;
		return;
	} else {
		decide_local(auth, q, v);
		/* AN AUTHORITY NOT SEALED THE PASSWORD YET asks another, unless it
		 * was told to decide itself. */
		if (strcmp(v->why, FZN_AUTH_WHY_UNSEALED) == 0 && auth->authorities && !told_where(auth)
		    && (r->n = auth->authorities(auth->ctx, q->audience, strlen(q->audience), 1, r->hosts, DECIDERS_MAX))
		               != 0
		    && r->n <= DECIDERS_MAX) {
			r->k = 1;
			relaying_begin(auth, q, r, v);
			d->relaying = 1;
			return;
		}
	}
	d->decided = 1;
	if (auth->decided)
		auth->decided(auth->ctx, v);
}

static int deciding_next(fzn_node_auth_deciding_t *d, uint8_t host[FZN_PUBKEY_LEN])
{
	if (d->decided || !d->relaying)
		return 0;
	if (relaying_next(d->auth, d->q, &d->r, host))
		return 1;
	relaying_end(d->auth, d->q, &d->r);
	d->relaying = 0;
	d->decided = 1;
	if (d->auth->decided)
		d->auth->decided(d->auth->ctx, &d->v);
	return 0;
}

int fzn_node_auth_decide(const fzn_node_auth_t *auth, const fzn_node_auth_question_t *q,
                         fzn_node_auth_verdict_t *v)
{
	fzn_node_auth_deciding_t room, *const d = &room;
	uint8_t host[FZN_PUBKEY_LEN];

	if (!question_ok(auth, q) || !v)
		return 0;
	memset(d, 0, sizeof(*d));
	d->auth = auth;
	d->q = q;
	d->ok = 1;
	deciding_start(d);
	while (deciding_next(d, host)) {
		fzn_node_auth_verdict_t got;

		memset(&got, 0, sizeof(got));
		relaying_took(auth, q, &d->r, auth->relay && auth->relay(auth->ctx, host, q, &got) ? &got : NULL);
		fzn_wipe(&got, sizeof(got));
	}
	*v = d->v;
	fzn_wipe(d, sizeof(*d));
	return 1;
}

fzn_node_auth_deciding_t *fzn_node_auth_ask_begin(const fzn_node_auth_t *auth, const uint8_t *line, size_t len)
{
	fzn_node_auth_deciding_t *d = calloc(1, sizeof(*d));

	if (!d)
		return NULL;
	d->auth = auth;
	d->q = &d->asked.q;
	d->ok = auth && line && parse_question(line, len, &d->asked) && question_ok(auth, d->q);
	if (!d->ok)
		return d;
	d->challenged = strcmp(d->q->method, "challenge") == 0;
	deciding_start(d);
	return d;
}

int fzn_node_auth_ask_next(fzn_node_auth_deciding_t *d, uint8_t host[FZN_PUBKEY_LEN],
                           const fzn_node_auth_question_t **question)
{
	if (!d || !d->ok || !deciding_next(d, host))
		return 0;
	*question = d->q;
	return 1;
}

void fzn_node_auth_ask_took(fzn_node_auth_deciding_t *d, const fzn_node_auth_verdict_t *verdict)
{
	if (d && d->ok && d->relaying)
		relaying_took(d->auth, d->q, &d->r, verdict);
}

size_t fzn_node_auth_ask_said(fzn_node_auth_deciding_t *d, char *reply, size_t cap)
{
	uint8_t host[FZN_PUBKEY_LEN];

	if (!d || !reply || cap < 64u)
		return 0;
	if (!d->ok)
		return REPLY("%s", ASK_USAGE);
	/* ANY STILL TO BE ASKED, taken as not answering. */
	while (deciding_next(d, host))
		relaying_took(d->auth, d->q, &d->r, NULL);
	return say_verdict(&d->v, d->challenged, reply, cap);
}

void fzn_node_auth_ask_end(fzn_node_auth_deciding_t *d)
{
	if (!d)
		return;
	fzn_wipe(d, sizeof(*d));
	free(d);
}

/* ---- the verbs ---- */

#define next_word next_word_at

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

static size_t say_verdict(const fzn_node_auth_verdict_t *v, int challenged, char *reply, size_t cap)
{
	static const char hex[] = "0123456789abcdef";
	char decider[2u * FZN_PUBKEY_LEN + 1u], esc[3u * FZN_AUTH_PRINCIPAL_MAX + 1u],
	     more[3u * FZN_AUTH_ATTRIBUTES_MAX + 1u];
	size_t i, w = 0;

	for (i = 0; i < FZN_PUBKEY_LEN; i++) {
		decider[2u * i] = hex[v->decider[i] >> 4];
		decider[2u * i + 1u] = hex[v->decider[i] & 15u];
	}
	decider[2u * FZN_PUBKEY_LEN] = '\0';
	if (v->busy)
		return REPLY("ok busy %lu %s\n", (unsigned long)v->busy, decider);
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
	if (challenged) {
		char proof[2u * FZN_AUTH_PROOF_MAX + 1u] = "-";

		for (i = 0; i < v->proof_len && i < FZN_AUTH_PROOF_MAX; i++)
			(void)snprintf(proof + 2u * i, 3u, "%02x", v->proof[i]);
		w = REPLY("ok admit %s %s %s %s %s\n", esc, v->source, decider, w ? more : "-", proof);
		fzn_wipe(proof, sizeof(proof));
		return w;
	}
	return REPLY("ok admit %s %s %s %s\n", esc, v->source, decider, w ? more : "-");
}

/* `n` hex digits, at most `max` bytes' worth, into `out`: 1, or 0. */
static int word_hex(const uint8_t *w, size_t n, uint8_t *out, size_t max, size_t *len)
{
	size_t i;

	if (!n || n % 2u || n / 2u > max)
		return 0;
	for (i = 0; i < n; i += 2u) {
		const int hi = nibble(w[i]), lo = nibble(w[i + 1u]);

		if (hi < 0 || lo < 0)
			return 0;
		out[i / 2u] = (uint8_t)(hi << 4 | lo);
	}
	*len = n / 2u;
	return 1;
}

/* A QUESTION'S WORDS, as `ask login` is typed: 1, or 0. */
static int parse_question(const uint8_t *at, size_t left, fzn_node_auth_asked_t *a)
{
	static const char *const METHODS[] = { "password", "challenge", "key", "certificate" };
	const uint8_t *w;
	size_t n, i, len = 0;

	memset(a, 0, sizeof(*a));
	if (!next_word(&at, &left, &w, &n) || !fzn_node_auth_audience_ok((const char *)w, n))
		return 0;
	memcpy(a->audience, w, n);
	if (!next_word(&at, &left, &w, &n))
		return 0;
	for (i = 0; i < 4u; i++)
		if (strlen(METHODS[i]) == n && !memcmp(METHODS[i], w, n))
			a->q.method = METHODS[i];
	if (!a->q.method)
		return 0;
	a->q.audience = a->audience;
	a->q.principal = a->principal;
	a->q.credential = a->credential;
	if (!by_password(&a->q)) {
		a->q.credential_len = FZN_PUBKEY_LEN;
		return next_word(&at, &left, &w, &n) && hex_key(w, n, a->credential) && !left;
	}
	if (!next_word(&at, &left, &w, &n) || !word_text(w, n, a->principal, sizeof(a->principal), &len)
	    || !fzn_node_auth_principal_ok(a->principal, len))
		return 0;
	if (strcmp(a->q.method, "password") == 0)
		return next_word(&at, &left, &w, &n)
		       && fzn_unescape(w, n, a->credential, FZN_AUTH_PASSWORD_MAX, &a->q.credential_len) && !left;
	if (!next_word(&at, &left, &w, &n) || !word_ok((const char *)w, n, FZN_AUTH_FORM_MAX))
		return 0;
	memcpy(a->form, w, n);
	a->q.form = a->form;
	a->q.challenge = a->challenge;
	return next_word(&at, &left, &w, &n)
	       && word_hex(w, n, a->challenge, sizeof(a->challenge), &a->q.challenge_len)
	       && next_word(&at, &left, &w, &n)
	       && word_hex(w, n, a->credential, FZN_AUTH_ANSWER_MAX, &a->q.credential_len) && !left;
}

static size_t ask_login(const fzn_node_auth_t *auth, const uint8_t *at, size_t left, char *reply,
                        size_t cap)
{
	fzn_node_auth_asked_t asked;
	fzn_node_auth_verdict_t v;
	const int ok = parse_question(at, left, &asked) && fzn_node_auth_decide(auth, &asked.q, &v),
	          challenged = ok && strcmp(asked.q.method, "challenge") == 0;
	size_t n;

	fzn_wipe(&asked, sizeof(asked));
	if (!ok)
		return REPLY("%s", ASK_USAGE);
	n = say_verdict(&v, challenged, reply, cap);
	fzn_wipe(v.proof, sizeof(v.proof));
	return n;
}

size_t fzn_node_auth_answer(const fzn_node_auth_t *auth, const uint8_t asker[FZN_PUBKEY_LEN],
                            const uint8_t *args, size_t len, uint8_t *out, size_t cap)
{
	fzn_node_auth_asked_t asked;
	fzn_node_auth_verdict_t v;
	int ok = auth && args && out && fzn_node_auth_question_read(args, len, &asked);
	size_t n;

	if (!ok)
		return 0;
	asked.q.asker = asker;
	/* WHOSE WORD THE GUESSER IS: the asking host's, so bound to it. Otherwise a
	 * member could make another's door wait. */
	if (asked.q.guesser) {
		uint8_t in[2u * FZN_PUBKEY_LEN];

		if (!asker || !auth->hash || !auth->hash->hash)
			return 0;
		memcpy(in, asker, FZN_PUBKEY_LEN);
		memcpy(in + FZN_PUBKEY_LEN, asked.guesser, FZN_PUBKEY_LEN);
		if (auth->hash->hash(auth->hash->ctx, asked.guesser, sizeof(asked.guesser), in, sizeof(in)) != 1) {
			fzn_wipe(&asked, sizeof(asked));
			return 0;
		}
	}
	ok = fzn_node_auth_decide_here(auth, &asked.q, &v);
	fzn_wipe(&asked, sizeof(asked));
	if (!ok)
		return 0;
	n = fzn_node_auth_verdict_write(&v, out, cap);
	fzn_wipe(v.proof, sizeof(v.proof));
	return n;
}

size_t fzn_node_auth_question_line(const fzn_node_auth_question_t *q, char *out, size_t cap)
{
	static const char hex[] = "0123456789abcdef";
	size_t at, w = 0, i;
	int k;

	if (!q || !out || !q->audience || !q->method || !q->principal
	    || !fzn_node_auth_audience_ok(q->audience, strlen(q->audience)))
		return 0;
	if (strcmp(q->method, "key") == 0 || strcmp(q->method, "certificate") == 0) {
		if (q->credential_len != FZN_PUBKEY_LEN
		    || cap < strlen(q->audience) + strlen(q->method) + 2u + 65u)
			return 0;
		k = snprintf(out, cap, "%s %s ", q->audience, q->method);
		if (k < 0)
			return 0;
		at = (size_t)k;
		for (i = 0; i < FZN_PUBKEY_LEN; i++) {
			out[at++] = hex[q->credential[i] >> 4];
			out[at++] = hex[q->credential[i] & 15u];
		}
		out[at] = '\0';
		return at;
	}
	if (strcmp(q->method, "password") != 0 || !q->credential_len)
		return 0;
	k = snprintf(out, cap, "%s password ", q->audience);
	if (k < 0 || (size_t)k >= cap)
		return 0;
	at = (size_t)k;
	if (fzn_escape((const uint8_t *)q->principal, strlen(q->principal), out + at, cap - at - 1u, &w)
	    != strlen(q->principal))
		return 0;
	at += w;
	if (at + 2u >= cap)
		return 0;
	out[at++] = ' ';
	w = 0;
	if (fzn_escape(q->credential, q->credential_len, out + at, cap - at - 1u, &w)
	    != q->credential_len)
		return 0;
	at += w;
	out[at] = '\0';
	return at;
}

int fzn_node_auth_outside_read(const uint8_t *answer, size_t len, fzn_node_auth_verdict_t *v)
{
	const uint8_t *w;
	size_t n, i;
	int admit;

	if (!answer || !v)
		return 0;
	while (len && (answer[len - 1u] == '\n' || answer[len - 1u] == ' '))
		len--;
	if (!next_word(&answer, &len, &w, &n))
		return 0;
	if (n == 7u && !memcmp(w, "unknown", 7u) && !len)
		return -1;
	admit = n == 5u && !memcmp(w, "admit", 5u);
	if (!admit && !(n == 6u && !memcmp(w, "refuse", 6u)))
		return 0;
	skip_spaces(&answer, &len);
	if (len > (admit ? FZN_AUTH_ATTRIBUTES_MAX : FZN_AUTH_WHY_MAX))
		return 0;
	for (i = 0; i < len; i++)
		if (answer[i] < 0x20u || answer[i] == 0x7fu)
			return 0;
	v->admit = admit;
	memcpy(admit ? v->attributes : v->why, answer, len);
	(admit ? v->attributes : v->why)[len] = '\0';
	return 1;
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

/* WHAT A PRINCIPAL LEFT BEHIND, gathered before any is cleared. */
typedef struct leavings {
	const char *principal, *id;
	size_t logins;		/* still kept, under any audience */
	char (*prints)[KEY_MAX + 1u];
	size_t n, cap;
	int failed;
} leavings_t;

static void leaving_login(void *ctx, const char *key, size_t key_len, const uint8_t *value,
                          size_t value_len)
{
	leavings_t *l = ctx;

	(void)value;
	(void)value_len;
	l->logins += key_len > ID_HEX && key[key_len - ID_HEX - 1u] == '/'
	             && !memcmp(key + key_len - ID_HEX, l->id, ID_HEX);
}

static void leaving_certificate(void *ctx, const char *key, size_t key_len, const uint8_t *value,
                                size_t value_len)
{
	leavings_t *l = ctx;
	char principal[FZN_AUTH_PRINCIPAL_MAX + 1u], label[FZN_AUTH_LABEL_MAX + 1u];
	uint8_t print[FZN_PUBKEY_LEN];

	if (l->failed || key_len > KEY_MAX
	    || !certificate_read(value, value_len, print, principal, label)
	    || strcmp(principal, l->principal) != 0)
		return;
	if (l->n == l->cap) {
		size_t want = l->cap ? 2u * l->cap : 8u;
		void *more = realloc(l->prints, want * sizeof(*l->prints));

		if (!more) {
			l->failed = 1;
			return;
		}
		l->prints = more;
		l->cap = want;
	}
	memcpy(l->prints[l->n], key, key_len);
	l->prints[l->n++][key_len] = '\0';
}

static const char *password_cleared(const fzn_node_auth_t *auth, const char *key, size_t key_len);

/* THE LAST LOGIN GONE, its password and certificates go too: they open
 * nothing without one, and kept, they came back into force for whoever was
 * given the name next (netcfgd). NULL, or why not. */
static const char *leave_nothing(const fzn_node_auth_t *auth, const char *principal, size_t len)
{
	leavings_t l = { principal, NULL, 0, NULL, 0, 0, 0 };
	char id[ID_HEX + 1u], key[KEY_MAX + 1u];
	const char *why = NULL;
	size_t i, key_len;

	if (!auth->each || !principal_id(auth, principal, len, id))
		return NULL;
	l.id = id;
	if (!auth->each(auth->ctx, LOGIN_PREFIX, sizeof(LOGIN_PREFIX) - 1u, leaving_login, &l))
		return "their password and certificates could not be looked for";
	if (l.logins)
		return NULL;
	key_len = password_key(auth, principal, len, key);
	if (key_len)
		why = password_cleared(auth, key, key_len);
	/* AND ITS MARK, with nobody left it could let in. */
	if (!why && (key_len = mark_key(auth, principal, len, key)) != 0u)
		why = auth->put(auth->ctx, key, key_len, 0, NULL, 0);
	if (!why && (!auth->each(auth->ctx, CERTIFICATE_PREFIX, sizeof(CERTIFICATE_PREFIX) - 1u,
	                         leaving_certificate, &l)
	             || l.failed))
		why = "their certificates could not be looked for";
	for (i = 0; !why && i < l.n; i++)
		why = auth->put(auth->ctx, l.prints[i], strlen(l.prints[i]), 0, NULL, 0);
	free(l.prints);
	return why;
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
	if (!set) {
		const char *why = auth->leaving ? auth->leaving(auth->ctx, audience, principal) : NULL;

		if (why)
			return REPLY("error the login stays: what it may do at this machine's door could not be taken away: %s\n", why);
		why = auth->put ? auth->put(auth->ctx, key, key_len, 0, NULL, 0) : "this host keeps no logins";
		if (why)
			return REPLY("error %s\n", why);
		why = leave_nothing(auth, principal, len);
		return why ? REPLY("error the login is gone, and %s\n", why) : REPLY("ok\n");
	}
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

/* EVERY FORM'S SECRET of the password `key` (`auth/password/ID`) taken away:
 * NULL, or why not. Before a new password too, so no old one answers a
 * challenge after it. */
static const char *forms_cleared(const fzn_node_auth_t *auth, const char *key)
{
	char of[KEY_MAX + 1u];
	const char *why = NULL;
	size_t i, n;

	for (i = 0; !why && auth->unseal && i < auth->n_forms; i++)
		if ((n = form_key(auth->forms[i]->name, key + sizeof(PASSWORD_PREFIX) - 1u, of)) != 0)
			why = auth->unseal(auth->ctx, of, n);
	return why;
}

/* THE SECRETS of a password just set, for each form an audience of the
 * principal's takes: NULL, or why not. */
static const char *forms_kept(const fzn_node_auth_t *auth, const char *key, const uint8_t *password,
                              size_t len)
{
	static const char hex[] = "0123456789abcdef";
	const char *id = key + sizeof(PASSWORD_PREFIX) - 1u, *why = NULL;
	uint8_t secret[FZN_AUTH_FORM_SECRET_MAX];
	char said[2u * FZN_AUTH_FORM_SECRET_MAX], of[KEY_MAX + 1u];
	size_t i, j, n;

	for (i = 0; !why && i < auth->n_forms; i++) {
		const fzn_node_auth_form_t *f = auth->forms[i];

		if (f->secret_len > sizeof(secret) || !form_wanted(auth, id, f->name)
		    || !(n = form_key(f->name, id, of)) || !f->secret(password, len, secret))
			continue;
		for (j = 0; j < f->secret_len; j++) {
			said[2u * j] = hex[secret[j] >> 4];
			said[2u * j + 1u] = hex[secret[j] & 15u];
		}
		why = auth->seal(auth->ctx, of, n, (const uint8_t *)said, 2u * f->secret_len);
	}
	fzn_wipe(secret, sizeof(secret));
	fzn_wipe(said, sizeof(said));
	return why;
}

/* A PASSWORD TAKEN AWAY from every authority, and the estate's own cell
 * where one was kept in the clear: NULL, or why not. */
static const char *password_cleared(const fzn_node_auth_t *auth, const char *key, size_t key_len)
{
	const char *why = forms_cleared(auth, key);

	if (!why && auth->unseal)
		why = auth->unseal(auth->ctx, key, key_len);
	if (why)
		return why;
	return auth->put ? auth->put(auth->ctx, key, key_len, 0, NULL, 0) : "this host keeps no logins";
}

size_t fzn_node_auth_characters(const uint8_t *text, size_t len)
{
	size_t i, n = 0;

	for (i = 0; i < len; i++)
		n += (text[i] & 0xc0u) != 0x80u;
	return n;
}

/* HOW ONE STANDS, sec 1847, so that whoever lets somebody in learns it here and
 * not from them: a login with no password, or one no door takes, was refused as
 * a wrong password is. */
static size_t get_password(const fzn_node_auth_t *auth, const uint8_t *at, size_t left, char *reply, size_t cap)
{
	char principal[FZN_AUTH_PRINCIPAL_MAX + 1u], key[KEY_MAX + 1u], mark[FZN_AUTH_MARK_LEN + 1u];
	uint8_t verifier[FZN_SETTING_VALUE_MAX];
	const uint8_t *w;
	size_t n, len = 0, v_len = 0, key_len;
	int set;

	if (!next_word(&at, &left, &w, &n) || left || !word_text(w, n, principal, sizeof(principal), &len)
	    || !fzn_node_auth_principal_ok(principal, len))
		return REPLY("malformed get login-password PRINCIPAL\n");
	key_len = password_key(auth, principal, len, key);
	set = key_len && secret_here(auth, key, key_len, verifier, &v_len);
	fzn_wipe(verifier, sizeof(verifier));
	fzn_node_auth_password_mark(auth, principal, mark);
	/* KEPT ELSEWHERE, sealed to the authorities alone, is known by its mark. */
	if (!set && (!mark[0] || !strcmp(mark, "none")))
		return REPLY("ok none\n");
	return REPLY("ok %s\n", mark[0] == 'p' ? "managed" : mark[0] == 's' ? "short" : "kept");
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
	/* WHAT THIS HOST COUNTED AS AN ASKER, knowing no verifier, starts again;
	 * every other count is the old password's. */
	{
		const guess_name_t name = guess_named(auth, principal, NULL, NULL, 0);

		guess_forget(auth, &name);
	}
	if (!set) {
		if (left && (skip_spaces(&at, &left), left))
			return REPLY("malformed remove login-password PRINCIPAL\n");
		{
			const char *why = password_marked(auth, principal, len, NULL, 0, 0);

			if (!why)
				why = password_cleared(auth, key, key_len);
			return why ? REPLY("error %s\n", why) : REPLY("ok\n");
		}
	}
	if (!next_word(&at, &left, &w, &n) || left
	    || !fzn_unescape(w, n, password, sizeof(password), &p_len) || !p_len)
		goto usage;
	v_len = auth->verifier_make ? auth->verifier_make(auth->ctx, password, p_len, verifier,
	                                                  sizeof(verifier))
	                            : 0u;
	if (!v_len || v_len > sizeof(verifier)) {
		fzn_wipe(password, sizeof(password));
		return REPLY("error no verifier could be made\n");
	}
	/* SEALED TO ITS AUTHORITIES, then the estate's own cell cleared, where
	 * one was kept in the clear: no other host holds a verifier. */
	{
		const char *why = auth->seal ? forms_cleared(auth, key)
		                             : "this host seals nothing, so it keeps no password";

		if (!why)
			why = password_marked(auth, principal, len, verifier, v_len,
			                      fzn_node_auth_characters(password, p_len) < FZN_AUTH_DOOR_PASSWORD_MIN);
		if (!why)
			why = auth->seal(auth->ctx, key, key_len, (const uint8_t *)verifier, v_len);
		if (!why)
			why = forms_kept(auth, key, password, p_len);
		fzn_wipe(verifier, sizeof(verifier));
		fzn_wipe(password, sizeof(password));
		if (why)
			return REPLY("error %s\n", why);
	}
	return put_said(auth, key, key_len, 0, NULL, 0, reply, cap);
usage:
	fzn_wipe(password, sizeof(password));
	return REPLY("malformed set login-password PRINCIPAL PASSWORD\n");
}

/* THE ROWS OF A LISTING, each the words it is listed as, kept until they
 * are sorted and paged. */
typedef struct gather {
	char **lines;
	size_t n, cap;
	int failed;
	/* One cell as its words, into `out`: 1, or 0 for one out of shape. */
	int (*words)(const uint8_t *value, size_t len, char *out, size_t cap);
} gather_t;

/* `text` escaped onto `out` at `*at`, `-` for none: 1, or 0 for no room. */
static int put_word(char *out, size_t cap, size_t *at, const char *text)
{
	size_t len = strlen(text), w = 0;

	if (!len) {
		if (*at + 2u > cap)
			return 0;
		out[(*at)++] = '-';
	} else {
		if (*at + 1u >= cap
		    || fzn_escape((const uint8_t *)text, len, out + *at, cap - *at - 1u, &w) != len)
			return 0;
		*at += w;
	}
	out[*at] = '\0';
	return 1;
}

static int login_words(const uint8_t *value, size_t len, char *out, size_t cap)
{
	char principal[FZN_AUTH_PRINCIPAL_MAX + 1u], attributes[FZN_AUTH_ATTRIBUTES_MAX + 1u];
	size_t at = 0;

	if (!row_read(value, len, principal, attributes) || !put_word(out, cap, &at, principal)
	    || at + 1u >= cap)
		return 0;
	out[at++] = ',';
	return put_word(out, cap, &at, attributes);
}

static int certificate_words(const uint8_t *value, size_t len, char *out, size_t cap)
{
	char principal[FZN_AUTH_PRINCIPAL_MAX + 1u], label[FZN_AUTH_LABEL_MAX + 1u];
	uint8_t print[FZN_PUBKEY_LEN];
	size_t at = 0;

	if (!certificate_read(value, len, print, principal, label)
	    || !put_word(out, cap, &at, principal) || at + 2u + 2u * FZN_PUBKEY_LEN >= cap)
		return 0;
	out[at++] = ',';
	memcpy(out + at, value, 2u * FZN_PUBKEY_LEN);
	at += 2u * FZN_PUBKEY_LEN;
	out[at++] = ',';
	return put_word(out, cap, &at, label);
}

static void gather_one(void *ctx, const char *key, size_t key_len, const uint8_t *value,
                       size_t value_len)
{
	gather_t *g = ctx;
	char words[3u * (FZN_AUTH_PRINCIPAL_MAX + FZN_AUTH_ATTRIBUTES_MAX) + 80u];
	size_t len;

	(void)key;
	(void)key_len;
	if (g->failed || !g->words(value, value_len, words, sizeof(words)))
		return;
	if (g->n == g->cap) {
		size_t want = g->cap ? 2u * g->cap : 32u;
		char **more = realloc(g->lines, want * sizeof(*more));

		if (!more) {
			g->failed = 1;
			return;
		}
		g->lines = more;
		g->cap = want;
	}
	len = strlen(words) + 1u;
	if (!(g->lines[g->n] = malloc(len))) {
		g->failed = 1;
		return;
	}
	memcpy(g->lines[g->n++], words, len);
}

/* A ROW'S NAME, what it is sorted and continued by: its words but the last,
 * which may be written anew -- the principal, or it and the fingerprint. */
static size_t name_len(const char *row)
{
	const char *last = strrchr(row, ',');

	return last ? (size_t)(last - row) : strlen(row);
}

static int by_name(const char *a, size_t a_len, const char *b, size_t b_len)
{
	int c = memcmp(a, b, a_len < b_len ? a_len : b_len);

	return c ? c : (a_len > b_len) - (a_len < b_len);
}

static int by_words(const void *a, const void *b)
{
	const char *x = *(char *const *)a, *y = *(char *const *)b;

	return by_name(x, name_len(x), y, name_len(y));
}

static void gather_free(gather_t *g)
{
	size_t i;

	for (i = 0; i < g->n; i++)
		free(g->lines[i]);
	free(g->lines);
}

/* THE CELLS UNDER `prefix` FROM THE `[FROM]`TH, or those `after NAME`, as
 * `ok FROM SHOWN MORE` and their words; 0 for either out of shape. A page
 * continued after the last row's name misses none and repeats none, whatever
 * was added or removed between; one continued at a number may (netcfgd). */
static size_t list_under(const fzn_node_auth_t *auth, const char *prefix,
                         int (*words)(const uint8_t *, size_t, char *, size_t), const uint8_t *at,
                         size_t left, char *reply, size_t cap)
{
	gather_t g = { NULL, 0, 0, 0, words };
	const uint8_t *w, *after = NULL;
	char head[64];
	size_t n = 0, from = 0, i, out = sizeof(head), shown = 0, after_len = 0;
	int h;

	if (next_word(&at, &left, &w, &n) && n == 5u && !memcmp(w, "after", 5u)) {
		if (!next_word(&at, &left, &after, &after_len) || left)
			return 0;
	} else if (n) {
		if (left || n > 9u)
			return 0;
		for (i = 0; i < n; i++) {
			if (w[i] < '0' || w[i] > '9')
				return 0;
			from = from * 10u + (size_t)(w[i] - '0');
		}
	}
	if (cap <= sizeof(head) || !auth->each
	    || !auth->each(auth->ctx, prefix, strlen(prefix), gather_one, &g) || g.failed) {
		gather_free(&g);
		return REPLY("error the logins could not be read\n");
	}
	if (g.n > 1u)
		qsort(g.lines, g.n, sizeof(*g.lines), by_words);
	while (after && from < g.n
	       && by_name(g.lines[from], name_len(g.lines[from]), (const char *)after, after_len) <= 0)
		from++;
	/* THE HEAD IS WRITTEN LAST, once SHOWN and MORE are known: room is
	 * kept for its longest. */
	for (i = from; i < g.n; i++) {
		size_t len = strlen(g.lines[i]);

		if (out + len + 3u > cap)
			break;
		reply[out++] = ' ';
		memcpy(reply + out, g.lines[i], len);
		out += len;
		shown++;
	}
	h = snprintf(head, sizeof(head), "ok %zu %zu %d", from, shown, from + shown < g.n ? 1 : 0);
	gather_free(&g);
	memmove(reply + h, reply + sizeof(head), out - sizeof(head));
	memcpy(reply, head, (size_t)h);
	out = out - sizeof(head) + (size_t)h;
	reply[out++] = '\n';
	reply[out] = '\0';
	return out;
}

static size_t list_login(const fzn_node_auth_t *auth, const uint8_t *at, size_t left, char *reply,
                         size_t cap)
{
	char prefix[sizeof(LOGIN_PREFIX) + FZN_AUTH_AUDIENCE_MAX + 1u];
	const uint8_t *w;
	size_t n, out;

	if (!next_word(&at, &left, &w, &n) || !fzn_node_auth_audience_ok((const char *)w, n))
		return REPLY("malformed list login AUDIENCE [FROM | after PRINCIPAL]\n");
	(void)snprintf(prefix, sizeof(prefix), LOGIN_PREFIX "%.*s/", (int)n, (const char *)w);
	out = list_under(auth, prefix, login_words, at, left, reply, cap);
	return out ? out : REPLY("malformed list login AUDIENCE [FROM | after PRINCIPAL]\n");
}

/* `set login-certificate PRINCIPAL SHA256 [LABEL]`, `remove
 * login-certificate SHA256` and `list login-certificate [FROM]`. */
static size_t certificate_local(const fzn_node_auth_t *auth, fzn_verb_t verb, const uint8_t *at,
                                size_t left, char *reply, size_t cap)
{
	char principal[FZN_AUTH_PRINCIPAL_MAX + 1u], label[FZN_AUTH_LABEL_MAX + 1u] = "",
	     key[KEY_MAX + 1u], value[FZN_SETTING_VALUE_MAX + 1u];
	uint8_t print[FZN_PUBKEY_LEN];
	const uint8_t *w;
	size_t n, len = 0, l_len = 0, out;

	if (verb == FZN_VERB_LIST) {
		out = list_under(auth, CERTIFICATE_PREFIX, certificate_words, at, left, reply, cap);
		return out ? out : REPLY("malformed list login-certificate [FROM | after PRINCIPAL,SHA256]\n");
	}
	if (verb == FZN_VERB_REMOVE) {
		if (!next_word(&at, &left, &w, &n) || !hex_key(w, n, print) || left)
			return REPLY("malformed remove login-certificate SHA256\n");
		return put_said(auth, key, certificate_key(print, key), 0, NULL, 0, reply, cap);
	}
	if (!next_word(&at, &left, &w, &n) || !word_text(w, n, principal, sizeof(principal), &len)
	    || !fzn_node_auth_principal_ok(principal, len) || !next_word(&at, &left, &w, &n)
	    || !hex_key(w, n, print))
		return REPLY("malformed set login-certificate PRINCIPAL SHA256 [LABEL]\n");
	skip_spaces(&at, &left);
	if (left && !word_text(at, left, label, sizeof(label), &l_len))
		return REPLY("malformed set login-certificate PRINCIPAL SHA256 [LABEL]\n");
	put_print(value, print);
	out = 2u * FZN_PUBKEY_LEN;
	value[out++] = ' ';
	if (!put_word(value, sizeof(value), &out, principal))
		return REPLY("error the certificate does not fit a setting\n");
	if (l_len) {
		if (out + 1u < sizeof(value))
			value[out++] = ' ';
		if (!put_word(value, sizeof(value), &out, label))
			return REPLY("error the certificate does not fit a setting\n");
	}
	return put_said(auth, key, certificate_key(print, key), 1, (const uint8_t *)value, out, reply, cap);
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
	} else if (n == 17u && memcmp(w, "login-certificate", 17u) == 0) {
		if (request->parsed != FZN_VERB_SET && request->parsed != FZN_VERB_REMOVE
		    && request->parsed != FZN_VERB_LIST)
			return 0;
	} else if (n == 14u && memcmp(w, "login-password", 14u) == 0) {
		if (request->parsed != FZN_VERB_SET && request->parsed != FZN_VERB_REMOVE && request->parsed != FZN_VERB_GET)
			return 0;
	} else {
		return 0;
	}
	/* THIS NODE'S OWN USER ONLY: a remote question comes by way of the
	 * relay (sec 1737's second stage), not this verb. */
	if (origin != FZN_ORIGIN_SAME_USER)
		return REPLY("denied the logins are this host's user's\n");
	if (n == 17u)
		return certificate_local(auth, request->parsed, at, left, reply, cap);
	if (n == 14u && request->parsed == FZN_VERB_GET)
		return get_password(auth, at, left, reply, cap);
	if (n == 14u)
		return set_password(auth, request->parsed == FZN_VERB_SET, at, left, reply, cap);
	if (ask)
		return ask_login(auth, at, left, reply, cap);
	if (request->parsed == FZN_VERB_LIST)
		return list_login(auth, at, left, reply, cap);
	return set_login(auth, request->parsed == FZN_VERB_SET, at, left, reply, cap);
}
