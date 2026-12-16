/* Where somebody here has logged in: node/visited.h, sec 1845. */

#include "visited.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../hex/hex.h"
#include "../local/escape.h"
#include "../wire/generated/visited_row.h"
#include "../wire/generated/visited_row_build.h"

#define ROW_MAX (83u + FZN_VISIT_WHERE_MAX + FZN_AUTH_PRINCIPAL_MAX + FZN_VISITED_NAME_MAX)
/* The longest row of a listing: each name three letters a byte. */
#define LINE_CAP (2u * FZN_PUBKEY_LEN + 3u * (FZN_AUTH_PRINCIPAL_MAX + FZN_VISITED_NAME_MAX) + FZN_VISIT_WHERE_MAX + 48u)

#define SAY(words) ((size_t)snprintf(reply, cap, "%s", words))

struct known {
	fzn_visit_code_t code;
	char principal[FZN_AUTH_PRINCIPAL_MAX + 1u];
	uint8_t name[FZN_VISITED_NAME_MAX];
	size_t name_len;
	uint64_t at_s;
	uint32_t uid;
};

static int subject_of(const fzn_hash_ops_t *hash, uint32_t uid, const uint8_t host[FZN_PUBKEY_LEN],
                      uint8_t out[FZN_PUBKEY_LEN])
{
	uint8_t in[4u + FZN_PUBKEY_LEN];
	size_t i;

	for (i = 0; i < 4u; i++)
		in[i] = (uint8_t)(uid >> (24u - 8u * i));
	memcpy(in + 4, host, FZN_PUBKEY_LEN);
	return hash->hash(hash->ctx, out, FZN_PUBKEY_LEN, in, sizeof(in));
}

static int ready(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash)
{
	return store && store->load && store->save && store->remove && hash && hash->hash;
}

/* THE ROW UNDER `subject`: 1 with it, 0 for none or one that is not a row. */
static int load(const fzn_persist_ops_t *store, const uint8_t subject[FZN_PUBKEY_LEN], struct known *k)
{
	uint8_t row[ROW_MAX];
	size_t len = 0, n;
	uint32_t need = 0;
	situ_msg_t m;
	situ_view_t v;

	memset(k, 0, sizeof(*k));
	if (!store->load(store->ctx, FZN_PERSIST_VISITED, subject, row, sizeof(row), &len)
	    || fzn_visited_row_visited_required(row, (uint32_t)len, &need) != SITU_OK || need != len)
		return 0;
	situ_msg_init(&m, row, (uint32_t)len);
	if (fzn_visited_row_visited_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_visited_row_visited_validate(v) != SITU_OK)
		return 0;
	k->uid = fzn_visited_row_visited_uid_get(v);
	k->at_s = fzn_visited_row_visited_at_s_get(v);
	memcpy(k->code.host, fzn_visited_row_visited_host_ptr(v), FZN_PUBKEY_LEN);
	memcpy(k->code.box, fzn_visited_row_visited_box_ptr(v), FZN_AGREE_PUBLIC_LEN);
	k->code.port = fzn_visited_row_visited_port_get(v);
	k->code.where_len = fzn_visited_row_visited_where_len(v);
	memcpy(k->code.where, fzn_visited_row_visited_where_ptr(v), k->code.where_len);
	n = fzn_visited_row_visited_principal_len(v);
	memcpy(k->principal, fzn_visited_row_visited_principal_ptr(v), n);
	k->name_len = fzn_visited_row_visited_name_len(v);
	if (k->name_len)
		memcpy(k->name, fzn_visited_row_visited_name_ptr(v), k->name_len);
	return 1;
}

static int save(const fzn_persist_ops_t *store, const uint8_t subject[FZN_PUBKEY_LEN], const struct known *k)
{
	uint8_t row[ROW_MAX];
	uint32_t wrote = 0;

	return fzn_visited_row_visited_build(row, sizeof(row), 1u, k->uid, k->at_s, k->code.host, k->code.box, k->code.port,
	                                     (const uint8_t *)k->code.where, (uint32_t)k->code.where_len,
	                                     (const uint8_t *)k->principal, (uint32_t)strlen(k->principal), k->name,
	                                     (uint32_t)k->name_len, &wrote)
	               == SITU_OK
	       && store->save(store->ctx, FZN_PERSIST_VISITED, subject, row, wrote);
}

int fzn_node_visited_keep(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, uint32_t uid,
                          const fzn_visit_code_t *code, const char *principal, uint64_t now_s)
{
	uint8_t subject[FZN_PUBKEY_LEN];
	struct known k;

	if (!ready(store, hash) || !code || !principal || strlen(principal) > FZN_AUTH_PRINCIPAL_MAX
	    || code->where_len > FZN_VISIT_WHERE_MAX || !subject_of(hash, uid, code->host, subject))
		return 0;
	(void)load(store, subject, &k); /* for its name */
	k.uid = uid;
	k.at_s = now_s;
	k.code = *code;
	(void)snprintf(k.principal, sizeof(k.principal), "%s", principal);
	return save(store, subject, &k);
}

int fzn_node_visited_find(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, uint32_t uid,
                          const uint8_t host[FZN_PUBKEY_LEN], fzn_visit_code_t *code,
                          char principal[FZN_AUTH_PRINCIPAL_MAX + 1u])
{
	uint8_t subject[FZN_PUBKEY_LEN];
	struct known k;

	if (!ready(store, hash) || !host || !code || !subject_of(hash, uid, host, subject) || !load(store, subject, &k)
	    || k.uid != uid || memcmp(k.code.host, host, FZN_PUBKEY_LEN) != 0)
		return 0;
	*code = k.code;
	if (principal)
		memcpy(principal, k.principal, sizeof(k.principal));
	return 1;
}

/* A MACHINE'S KEY, a word of 64 hex digits: 1 with it in `out`. */
static int key_of(const uint8_t *w, size_t n, uint8_t out[FZN_PUBKEY_LEN])
{
	size_t i;
	int hi, lo;

	if (n != 2u * FZN_PUBKEY_LEN)
		return 0;
	for (i = 0; i < FZN_PUBKEY_LEN; i++) {
		if ((hi = fzn_hex_digit_lower(w[2u * i])) < 0 || (lo = fzn_hex_digit_lower(w[2u * i + 1u])) < 0)
			return 0;
		out[i] = (uint8_t)((hi << 4) | lo);
	}
	return 1;
}

/* THE NEXT WORD of `*at`: 1 with it, 0 at the end. */
static int word(const uint8_t **at, size_t *left, const uint8_t **w, size_t *n)
{
	while (*left && **at == ' ')
		(*at)++, (*left)--;
	for (*w = *at, *n = 0; *left && **at != ' '; (*at)++, (*left)--)
		(*n)++;
	return *n != 0u;
}

struct walk {
	const fzn_persist_ops_t *store;
	uint32_t uid;
	size_t from, total, shown, len, cap;
	int full;
	char *rows;
	/* FOR `remove visited all`: each in turn, a row's subject kept until the
	 * walk is over, as a walk must not be cut under. */
	uint8_t (*gone)[FZN_PUBKEY_LEN];
	size_t n_gone, cap_gone;
	int failed;
};

static int list_one(void *arg, const uint8_t subject[FZN_PUBKEY_LEN])
{
	struct walk *w = arg;
	struct known k;
	char line[LINE_CAP], host[2u * FZN_PUBKEY_LEN + 1u];
	char who[3u * FZN_AUTH_PRINCIPAL_MAX + 1u], name[3u * FZN_VISITED_NAME_MAX + 1u];
	size_t e = 0, i;
	int n;

	if (!load(w->store, subject, &k) || k.uid != w->uid)
		return 1;
	if (w->total++ < w->from || w->full)
		return 1;
	(void)fzn_escape((const uint8_t *)k.principal, strlen(k.principal), who, sizeof(who) - 1u, &e);
	who[e] = '\0';
	e = 0;
	(void)fzn_escape(k.name, k.name_len, name, sizeof(name) - 1u, &e);
	name[e] = '\0';
	for (i = 0; i < FZN_PUBKEY_LEN; i++)
		fzn_hex_byte(k.code.host[i], host + 2u * i);
	host[2u * FZN_PUBKEY_LEN] = '\0';
	n = snprintf(line, sizeof(line), " %s,%s,%s:%u,%llu,%s", host, who, k.code.where, (unsigned)k.code.port,
	             (unsigned long long)k.at_s, e ? name : "-");
	if (n <= 0 || (size_t)n >= sizeof(line) || w->len + (size_t)n + 2u > w->cap) {
		w->full = 1;
		return 1;
	}
	memcpy(w->rows + w->len, line, (size_t)n);
	w->len += (size_t)n;
	w->shown++;
	return 1;
}

/* THE COUNTS COME FIRST and are known last: the rows past the widest head, and
 * moved up to it. */
static size_t list(const fzn_persist_ops_t *store, uint32_t uid, size_t from, char *reply, size_t cap)
{
	char head[80];
	struct walk w;
	size_t n;

	if (cap <= sizeof(head) + 2u)
		return 0;
	memset(&w, 0, sizeof(w));
	w.store = store;
	w.uid = uid;
	w.from = from;
	w.rows = reply + sizeof(head);
	w.cap = cap - sizeof(head);
	if (!fzn_persist_each(store, FZN_PERSIST_VISITED, list_one, &w))
		return SAY("error the machines logged in at did not read\n");
	n = (size_t)snprintf(head, sizeof(head), "ok %zu %zu %zu", from, w.shown,
	                     w.total > from + w.shown ? w.total - from - w.shown : 0u);
	memcpy(reply, head, n);
	memmove(reply + n, w.rows, w.len);
	n += w.len;
	reply[n++] = '\n';
	reply[n] = '\0';
	return n;
}

static int gather_one(void *arg, const uint8_t subject[FZN_PUBKEY_LEN])
{
	struct walk *w = arg;
	struct known k;

	if (!load(w->store, subject, &k) || k.uid != w->uid)
		return 1;
	if (w->n_gone == w->cap_gone) {
		const size_t cap = w->cap_gone ? 2u * w->cap_gone : 16u;
		uint8_t(*const grown)[FZN_PUBKEY_LEN] = realloc(w->gone, cap * sizeof(*grown));

		if (!grown) {
			w->failed = 1;
			return 0;
		}
		w->gone = grown;
		w->cap_gone = cap;
	}
	memcpy(w->gone[w->n_gone++], subject, FZN_PUBKEY_LEN);
	return 1;
}

static size_t forget_all(const fzn_persist_ops_t *store, uint32_t uid, char *reply, size_t cap)
{
	struct walk w;
	size_t i, gone = 0;

	memset(&w, 0, sizeof(w));
	w.store = store;
	w.uid = uid;
	w.failed = !fzn_persist_each(store, FZN_PERSIST_VISITED, gather_one, &w) || w.failed;
	for (i = 0; i < w.n_gone; i++)
		gone += store->remove(store->ctx, FZN_PERSIST_VISITED, w.gone[i]) != 0;
	w.failed |= gone != w.n_gone;
	free(w.gone);
	if (w.failed)
		return SAY("error not every machine was forgotten\n");
	return (size_t)snprintf(reply, cap, "ok %zu\n", gone);
}

size_t fzn_node_visited_local(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, uint32_t uid,
                              const fzn_request_t *request, char *reply, size_t cap)
{
	const uint8_t *at = request ? request->arg : NULL, *w;
	size_t left = request ? request->arg_len : 0u, n, i, from = 0;
	uint8_t host[FZN_PUBKEY_LEN], subject[FZN_PUBKEY_LEN];
	const int verb = request ? (int)request->parsed : 0;
	struct known k;

	if (!at || !reply || cap < 2u || !word(&at, &left, &w, &n) || n != 7u || memcmp(w, "visited", 7u) != 0
	    || (verb != FZN_VERB_LIST && verb != FZN_VERB_SET && verb != FZN_VERB_REMOVE))
		return 0;
	if (!ready(store, hash))
		return SAY("error this node keeps no machines logged in at\n");
	if (verb == FZN_VERB_LIST) {
		if (word(&at, &left, &w, &n)) {
			for (i = 0; i < n && n <= 9u && w[i] >= '0' && w[i] <= '9'; i++)
				from = from * 10u + (size_t)(w[i] - '0');
			if (i != n || left)
				return SAY("malformed list visited [FROM]\n");
		}
		return list(store, uid, from, reply, cap);
	}
	if (!word(&at, &left, &w, &n))
		return SAY("malformed set visited HOST [NAME], or remove visited HOST|all\n");
	if (verb == FZN_VERB_REMOVE && n == 3u && !memcmp(w, "all", 3u) && !left)
		return forget_all(store, uid, reply, cap);
	if (!key_of(w, n, host))
		return SAY("malformed HOST is the machine's key, 64 hex digits\n");
	if (!subject_of(hash, uid, host, subject) || !load(store, subject, &k) || k.uid != uid)
		return SAY("error nobody logged in there from here\n");
	if (verb == FZN_VERB_REMOVE) {
		if (left)
			return SAY("malformed remove visited HOST|all\n");
		if (!store->remove(store->ctx, FZN_PERSIST_VISITED, subject))
			return SAY("error it would not go\n");
		return SAY("ok 1\n");
	}
	k.name_len = 0;
	if (word(&at, &left, &w, &n)) {
		if (left || !fzn_unescape(w, n, k.name, sizeof(k.name), &k.name_len))
			return SAY("malformed NAME is one escaped word of at most 64 bytes\n");
		for (i = 0; i < k.name_len; i++)
			if (k.name[i] < 0x20u || k.name[i] == 0x7fu)
				return SAY("malformed NAME holds a control character\n");
	}
	if (!save(store, subject, &k))
		return SAY("error the name was not kept\n");
	return SAY("ok\n");
}
