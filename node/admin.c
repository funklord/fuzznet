/* See admin.h. */

#include "admin.h"
#include "word.h"
#include "../constant_time/constant_time.h"
#include "../state/schema.h"
#include "types.h"

#include "peer_persist.h"
#include "roots.h"
#include "apply.h"
#include "roster.h"
#include "settings.h"
#include "../provision/provision.h"
#include "../contact/contact.h"
#include "groups.h"
#include "../log/rules.h"
#include "../notes/received.h"
#include "../notes/share.h"
#include "../log/cause.h"
#include "members.h"
#include "succession.h"
#include "received.h"
#include "../net/stream.h"
#include "../net/udp.h"
#include "../wire/generated/address_build.h"
#include "../hex/hex.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* To the log the roots were given, as `node/roots.c` has it: what a verb
 * decided and its answer does not say. */
#ifdef FZN_FLOG_ON
#include "flog.h"
#define ADMIN_LOG(admin, sev, ...)                                                             \
	do {                                                                                   \
		if ((admin)->roots && (admin)->roots->log)                                     \
			flog_printf((admin)->roots->log, "node/admin", sev, FLOG_MSG_NONE, __VA_ARGS__); \
	} while (0)
#else
#define ADMIN_LOG(admin, sev, ...) ((void)0)
#endif

static int log_grant(struct fzn_node_admin *admin, const uint8_t device[FZN_PUBKEY_LEN]);
static fzn_persist_err_t reload_peers(fzn_node_admin_t *admin, size_t *loaded);

/* `ok ` and the whole card text must fit one reply line, or `add peer` is a
 * verb this node cannot answer. Pinned at TWO hops -- a card from the root,
 * and one from a member the root granted -- which is every card this node
 * makes unless it joined through a member of a member. A deeper card is
 * refused at the verb with an error saying so; `fuzznetd --pair` prints any
 * length. sec 391. */
#define ADMIN_CARD_HOPS 2u
/* A root by identity pairs with one hop and a proof: one add fits a reply
 * line and two do not. sec 419. */
#define ADMIN_CARD_PROOF 1u
_Static_assert(3u + FZN_PROVISION_TEXT_PREFIX_LEN
                       + FZN_PROVISION_TEXT_BODY_LEN(FZN_PROVISION_LEN(1, ADMIN_CARD_PROOF))
                   <= FZN_REPLY_MAX,
               "a one-hop card with ADMIN_CARD_PROOF adds does not fit one reply line");
_Static_assert(3u + FZN_PROVISION_TEXT_PREFIX_LEN
                       + FZN_PROVISION_TEXT_BODY_LEN(FZN_PROVISION_LEN(1, ADMIN_CARD_PROOF + 1u))
                   > FZN_REPLY_MAX,
               "ADMIN_CARD_PROOF is smaller than a reply line allows");
/* `grant admin` answers the grantee's whole chain as `h` items: two fit one
 * reply line and three do not. sec 416. */
#define ADMIN_CHAIN_HOPS 2u
_Static_assert(3u + (ADMIN_CHAIN_HOPS * (2u + (FZN_HOP_LEN * 2u))) <= FZN_REPLY_MAX,
               "an admin chain of ADMIN_CHAIN_HOPS does not fit one reply line");
_Static_assert(3u + FZN_PROVISION_TEXT_PREFIX_LEN
                       + FZN_PROVISION_TEXT_BODY_LEN(FZN_PROVISION_LEN(ADMIN_CARD_HOPS, 0))
                   <= FZN_REPLY_MAX,
               "a two-hop pairing card does not fit one reply line");
_Static_assert(FZN_NODE_LOCAL_REPLY_MAX >= FZN_REPLY_MAX + 1u,
               "the node's local reply buffer cannot hold a whole reply line");

static const uint8_t SUBJECT_PEER[] = "peer ";
static const uint8_t SUBJECT_PEERS[] = "peer";

static size_t answer(char *reply, size_t cap, fzn_reply_t kind, const char *detail,
                     size_t detail_len)
{
	size_t len = 0;

	if (fzn_reply_compose((uint8_t *)reply, cap, &len, kind, (const uint8_t *)detail,
	                      detail_len) != FZN_COMPOSE_OK)
		return 0;
	return len;
}

static size_t answer_text(char *reply, size_t cap, fzn_reply_t kind, const char *detail)
{
	return answer(reply, cap, kind, detail, detail ? strlen(detail) : 0u);
}

/* Hex to bytes, exactly `len` of them from exactly `2 * len` characters. The
 * fifth hand-rolled table in this tree (sec 368 counted four); the shared
 * helper is still a signal rather than something to extract in passing. */
static int unhex(const uint8_t *text, size_t text_len, uint8_t *out, size_t len)
{
	size_t i;

	if (text_len != len * 2u)
		return 0;
	for (i = 0; i < text_len; i++) {
		uint8_t c = text[i];
		unsigned v;

		if (c >= '0' && c <= '9')
			v = (unsigned)(c - '0');
		else if (c >= 'a' && c <= 'f')
			v = 10u + (unsigned)(c - 'a');
		else if (c >= 'A' && c <= 'F')
			v = 10u + (unsigned)(c - 'A');
		else
			return 0;
		if (i % 2u == 0u)
			out[i / 2u] = (uint8_t)(v << 4);
		else
			out[i / 2u] = (uint8_t)(out[i / 2u] | v);
	}
	return 1;
}

/* PAIR `record`'s host INTO THE RUNNING NODE under `authority`: paired and
 * saved, the live peer set reloaded from the store, and the grant logged in
 * this node's stream (sec 508). NULL on success with the card in `card`, or
 * what went wrong. A reload that fails leaves the node serving the set it
 * had, and says so: the device is paired and saved, and serves from the next
 * successful reload or restart, which is worse than now and better than a
 * half-updated table. */
static const char *pair_running(fzn_node_admin_t *admin, fzn_prekey_record_t record,
                                const fzn_node_authority_t *authority, int delegable,
                                uint8_t *card, size_t card_cap, size_t *card_len)
{
	fzn_node_pair_err_t perr;
	size_t loaded = 0;
	uint64_t now = admin->state->clock ? admin->state->clock() : 0u;
	char host[FZN_PROVISION_HOST_MAX + 1u];
	uint16_t port = 0;

	if (!admin->address || !admin->address(admin->address_ctx, host, &port)) {
		host[0] = '\0';
		port = 0;
	}
	perr = fzn_node_pair_at(admin->id, admin->state->config.root,
	                        &admin->state->config.remote_capability, authority, delegable,
	                        admin->store, record, now, now + admin->card_lifetime, host,
	                        strlen(host), host[0] ? port : 0u, card, card_cap, card_len);
	if (perr != FZN_NODE_PAIR_OK)
		return fzn_node_pair_err_str(perr);
	if (reload_peers(admin, &loaded)
	    != FZN_PERSIST_OK)
		return "paired and saved, and the running peer set did not reload";
	admin->state->peers = admin->peers;
	admin->state->peer_count = loaded;
	if (!log_grant(admin, record.host))
		return "paired and saved, and the grant is not in this node's log: it would fall at "
		       "this node's revocation";
	return NULL;
}

static size_t add_peer(fzn_node_admin_t *admin, const uint8_t *hex, size_t hex_len,
                       char *reply, size_t cap)
{
	uint8_t record_bytes[FZN_PREKEY_LEN_TOTAL];
	uint8_t card[FZN_PROVISION_MAX_LEN];
	char text[FZN_PROVISION_TEXT_MAX_LEN];
	fzn_prekey_record_t record;
	size_t card_len = 0;
	const char *why;
	static uint8_t proof[FZN_PROVISION_PROOF_MAX][FZN_PROVISION_PROOF_ITEM_LEN];
	static fzn_node_authority_t by_identity;
	const fzn_node_authority_t *authority = admin->authority;
	const uint8_t *word, *rest = hex;
	size_t word_len = 0, rest_len = hex_len;
	int delegable = 0;

	/* `delegable` AFTER THE RECORD, as `fuzznetd --pair --delegable`: a
	 * member that may pair devices of its own, which is what a device
	 * joining the estate needs (sec 638). */
	if (!fzn_next_word(&rest, &rest_len, &word, &word_len))
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a prekey record");
	hex = word;
	hex_len = word_len;
	if (rest_len) {
		if (!fzn_next_word(&rest, &rest_len, &word, &word_len) || rest_len || word_len != 9u
		    || memcmp(word, "delegable", 9u) != 0)
			return answer_text(reply, cap, FZN_REPLY_MALFORMED,
			                   "after the record, only `delegable`");
		delegable = 1;
	}
	if (!unhex(hex, hex_len, record_bytes, sizeof(record_bytes))
	    || fzn_prekey_open(record_bytes, sizeof(record_bytes), &record) != FZN_PREKEY_OK)
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a prekey record");

	/* AS A ROOT BY IDENTITY, sec 419, when this node's identity stands as a
	 * root other than the genesis and the card -- one hop and the proof --
	 * fits one reply line: a shorter card than a joined chain gives. */
	if (admin->roots
	    && memcmp(admin->state->config.root, admin->id->pubkey, FZN_PUBKEY_LEN) != 0
	    && fzn_node_roots_identity_root(admin->roots, admin->store, admin->id->pubkey, proof,
	                                    &by_identity) == FZN_NODE_ROOTS_OK
	    && by_identity.proof_count <= ADMIN_CARD_PROOF)
		authority = &by_identity;

	/* A CARD THAT WILL NOT FIT THE REPLY IS REFUSED BEFORE ANYTHING IS
	 * PAIRED: afterwards the device would be saved and its card lost. */
	/* THROUGH A ROOT KEY, sec 411, the card is two hops and a proof: past
	 * one reply line by construction, so said here rather than found by a
	 * pairing that cannot answer. */
	if (!authority
	    && memcmp(admin->state->config.root, admin->id->pubkey, FZN_PUBKEY_LEN) != 0
	    && admin->roots && admin->roots->key_held
	    && fzn_node_roots_stands(admin->roots, admin->roots->key))
		return answer_text(reply, cap, FZN_REPLY_ERROR,
		                   "this node pairs through its root key, and that card is too "
		                   "long for one reply line; pair with fuzznetd --pair");
	if (authority && authority->hop_count + 1u > ADMIN_CARD_HOPS)
		return answer_text(reply, cap, FZN_REPLY_ERROR,
		                   "this node's chain is too deep for a card on one reply line; "
		                   "pair with fuzznetd --pair");
	why = pair_running(admin, record, authority, delegable, card, sizeof(card), &card_len);
	if (why)
		return answer_text(reply, cap, FZN_REPLY_ERROR, why);

	if (fzn_provision_text(card, card_len, text, sizeof(text)) != FZN_PROVISION_OK)
		return answer_text(reply, cap, FZN_REPLY_ERROR,
		                   "paired and saved, and the card would not encode");
	return answer(reply, cap, FZN_REPLY_OK, text, strlen(text));
}

/* WHETHER `peer` IS SERVED BY A ROOT OF THIS ESTATE, sec 1763, and not by one
 * it or this host had before it joined: such a row opens every frame of the
 * peer's and authorises none, so left as it was the two never spoke again. */
static int peer_of_estate(const fzn_node_admin_t *admin, const fzn_node_peer_t *peer)
{
	const uint8_t *first = peer->hop_count ? peer->hop_bytes[0] + FZN_HOP_OFF_GRANTOR : NULL;

	return first
	       && (fzn_ct_memeq(first, admin->state->config.root, FZN_PUBKEY_LEN)
	           || (admin->roots && fzn_node_roots_known(admin->roots, first)));
}

int fzn_node_admin_pair_sibling(fzn_node_admin_t *admin,
                                const uint8_t prekey[FZN_PREKEY_LEN_TOTAL], const char **why)
{
	static uint8_t card[FZN_PROVISION_MAX_LEN];
	static uint8_t proof[FZN_PROVISION_PROOF_MAX][FZN_PROVISION_PROOF_ITEM_LEN];
	static fzn_node_authority_t by_identity;
	const fzn_node_authority_t *authority;
	fzn_prekey_record_t record;
	size_t card_len = 0, i;
	const char *err;

	if (why)
		*why = NULL;
	/* THIS NODE'S OWN PREKEY needs no check here: the session layer
	 * refuses a session with oneself (FZN_SESSION_ERR_SELF), so pairing it
	 * fails below, and a check here could not be told apart from it. */
	if (!admin || !admin->id || !admin->state || !admin->store || !admin->peers || !prekey
	    || fzn_prekey_open(prekey, FZN_PREKEY_LEN_TOTAL, &record) != FZN_PREKEY_OK)
		return -1;
	/* A HOST THIS NODE ALREADY SERVES IS LEFT AS IT IS: re-pairing would
	 * replace its grant -- a member this node admitted would lose the
	 * delegable grant it joined with. */
	for (i = 0; i < admin->state->peer_count; i++)
		if (fzn_ct_memeq(admin->state->peers[i].sender, record.host, FZN_PUBKEY_LEN)
		    && peer_of_estate(admin, &admin->state->peers[i]))
			return 0;
	authority = admin->authority;
	if (admin->roots
	    && memcmp(admin->state->config.root, admin->id->pubkey, FZN_PUBKEY_LEN) != 0
	    && fzn_node_roots_identity_root(admin->roots, admin->store, admin->id->pubkey, proof,
	                                    &by_identity) == FZN_NODE_ROOTS_OK)
		authority = &by_identity;
	err = pair_running(admin, record, authority, 0, card, sizeof(card), &card_len);
	fzn_wipe(card, sizeof(card));
	if (why)
		*why = err;
	return err ? -1 : 1;
}

int fzn_node_admin_pair_sibling_member(fzn_node_admin_t *admin,
                                       const uint8_t prekey[FZN_PREKEY_LEN_TOTAL],
                                       const uint8_t (*chain)[FZN_HOP_LEN], size_t hop_count,
                                       const char **why)
{
	fzn_prekey_record_t record;
	fzn_node_pair_err_t perr;
	size_t loaded = 0, i;
	uint64_t now;

	if (why)
		*why = NULL;
	if (!admin || !admin->id || !admin->state || !admin->store || !admin->peers || !prekey
	    || !chain || fzn_prekey_open(prekey, FZN_PREKEY_LEN_TOTAL, &record) != FZN_PREKEY_OK)
		return -1;
	for (i = 0; i < admin->state->peer_count; i++)
		if (fzn_ct_memeq(admin->state->peers[i].sender, record.host, FZN_PUBKEY_LEN)
		    && peer_of_estate(admin, &admin->state->peers[i]))
			return 0;
	now = admin->state->clock ? admin->state->clock() : 0u;
	perr = fzn_node_pair_member(admin->id, admin->state->config.root,
	                            &admin->state->config.remote_capability, admin->store, record,
	                            chain, hop_count, now);
	if (perr != FZN_NODE_PAIR_OK) {
		if (why)
			*why = fzn_node_pair_err_str(perr);
		return -1;
	}
	if (reload_peers(admin, &loaded) != FZN_PERSIST_OK) {
		if (why)
			*why = "paired and saved, and the running peer set did not reload";
		return -1;
	}
	admin->state->peers = admin->peers;
	admin->state->peer_count = loaded;
	return 1;
}

int fzn_node_admin_pair_invited(fzn_node_admin_t *admin,
                                const uint8_t prekey[FZN_PREKEY_LEN_TOTAL], int delegable,
                                uint8_t *card, size_t card_cap, size_t *card_len,
                                const char **why)
{
	static uint8_t proof[FZN_PROVISION_PROOF_MAX][FZN_PROVISION_PROOF_ITEM_LEN];
	static fzn_node_authority_t by_identity;
	const fzn_node_authority_t *authority;
	fzn_prekey_record_t record;
	size_t i;
	const char *err;

	if (why)
		*why = NULL;
	if (!admin || !admin->id || !admin->state || !admin->store || !admin->peers || !prekey
	    || !card || !card_len
	    || fzn_prekey_open(prekey, FZN_PREKEY_LEN_TOTAL, &record) != FZN_PREKEY_OK)
		return 0;
	for (i = 0; i < admin->state->peer_count; i++)
		if (fzn_ct_memeq(admin->state->peers[i].sender, record.host, FZN_PUBKEY_LEN)) {
			if (why)
				*why = "this device is already paired here";
			return 0;
		}
	authority = admin->authority;
	if (admin->roots
	    && memcmp(admin->state->config.root, admin->id->pubkey, FZN_PUBKEY_LEN) != 0
	    && fzn_node_roots_identity_root(admin->roots, admin->store, admin->id->pubkey, proof,
	                                    &by_identity) == FZN_NODE_ROOTS_OK)
		authority = &by_identity;
	err = pair_running(admin, record, authority, delegable, card, card_cap, card_len);
	if (why)
		*why = err;
	return !err;
}

/* Is `arg` the subject `peer`, alone or followed by a space and more? Sets
 * `rest` to what follows the space, or to nothing for `peer` alone. */
static int subject_peer(const fzn_request_t *request, const uint8_t **rest, size_t *rest_len)
{
	*rest = NULL;
	*rest_len = 0;
	if (!request->arg)
		return 0;
	if (request->arg_len == sizeof(SUBJECT_PEERS) - 1u
	    && memcmp(request->arg, SUBJECT_PEERS, request->arg_len) == 0)
		return 1;
	if (request->arg_len > sizeof(SUBJECT_PEER) - 1u
	    && memcmp(request->arg, SUBJECT_PEER, sizeof(SUBJECT_PEER) - 1u) == 0) {
		*rest = request->arg + (sizeof(SUBJECT_PEER) - 1u);
		*rest_len = request->arg_len - (sizeof(SUBJECT_PEER) - 1u);
		return 1;
	}
	return 0;
}

static void put_hex(char *out, const uint8_t *in, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++) {
		fzn_hex_byte(in[i], out + i * 2u);
	}
}

/* `list peer [FROM]`: `ok TOTAL FROM KEY KEY ...`, as many keys as fit one
 * reply line from FROM onward.
 *
 * PAGED, NOT TRUNCATED. Sixty-four peers at sixty-five characters each will
 * not fit a line, and a list that silently stopped at the fifteenth would be
 * the short answer `persist.h` refuses for `list` -- a node that appears to
 * hold fewer devices than it does. The total is stated, so a caller knows
 * whether to ask again and from where. */
static size_t list_peers(fzn_node_admin_t *admin, const uint8_t *from_text, size_t from_len,
                         char *reply, size_t cap)
{
	char detail[FZN_REPLY_MAX];
	size_t from = 0, total = admin->state->peer_count, at, i;
	/* THE PAGE FOLLOWS THE BUFFER IT IS WRITTEN INTO, not only the line
	 * bound: the remote path's default reply buffer is FZN_NODE_REPLY_MAX,
	 * half the grammar's, and a page sized for the grammar would fail to
	 * compose there and the caller would hear nothing. Less `ok ` and the
	 * newline: `fzn_reply_ok_room`. */
	size_t limit = fzn_reply_ok_room(cap);
	int n;

	for (i = 0; i < from_len; i++) {
		if (from_text[i] < '0' || from_text[i] > '9' || from > total)
			return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a peer index");
		from = (from * 10u) + (size_t)(from_text[i] - '0');
	}
	if (from > total)
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "past the last peer");
	n = snprintf(detail, sizeof(detail), "%zu %zu", total, from);
	if (n < 0 || (size_t)n >= sizeof(detail))
		return 0;
	at = (size_t)n;
	/* One space and 64 hex characters per key, within that room; a
	 * contact's key is followed by `,contact`, since a peer paired for a
	 * share is no member (sec 436). */
	for (i = from; i < total; i++) {
		int contact = fzn_node_peer_contact(&admin->state->config, &admin->state->peers[i]);
		size_t need = 1u + (FZN_PUBKEY_LEN * 2u) + (contact ? 8u : 0u);

		if (at + need > limit)
			break;
		detail[at++] = ' ';
		put_hex(detail + at, admin->state->peers[i].sender, FZN_PUBKEY_LEN);
		at += FZN_PUBKEY_LEN * 2u;
		if (contact) {
			memcpy(detail + at, ",contact", 8u);
			at += 8u;
		}
	}
	return answer(reply, cap, FZN_REPLY_OK, detail, at);
}

/* Is `arg` the word `WORD`, alone or followed by a space and more? */
static int subject_word(const fzn_request_t *request, const char *word, const uint8_t **rest,
                        size_t *rest_len)
{
	const uint8_t *WORD = (const uint8_t *)word;
	const size_t w = strlen(word);

	*rest = NULL;
	*rest_len = 0;
	if (!request->arg || request->arg_len < w || memcmp(request->arg, WORD, w) != 0)
		return 0;
	if (request->arg_len == w)
		return 1;
	if (request->arg[w] != ' ')
		return 0;
	*rest = request->arg + w + 1u;
	*rest_len = request->arg_len - w - 1u;
	return 1;
}

static int subject_revocation(const fzn_request_t *request, const uint8_t **rest,
                              size_t *rest_len)
{
	return subject_word(request, "revocation", rest, rest_len);
}

/* `remove peer KEY`: un-pair a device from the RUNNING node. The store forgets
 * it and the live set is reloaded from the store, as after a pairing, so the
 * device's next frame finds no session and is dropped. */
static size_t remove_peer(fzn_node_admin_t *admin, const uint8_t *hex, size_t hex_len,
                          char *reply, size_t cap)
{
	uint8_t sender[FZN_PUBKEY_LEN];
	size_t loaded = 0;

	if (!unhex(hex, hex_len, sender, sizeof(sender)))
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a peer key");
	if (!fzn_node_find_peer(admin->state->peers, admin->state->peer_count, sender))
		return answer_text(reply, cap, FZN_REPLY_ERROR, "no such peer");
	if (fzn_node_peer_remove(admin->store, sender) != FZN_PERSIST_OK)
		return answer_text(reply, cap, FZN_REPLY_ERROR, "this store cannot forget the peer");
	/* THE STORE FIRST, THEN THE LIVE SET. A reload that fails leaves the
	 * node serving a set that still holds the device, and says so -- the
	 * one direction where carrying on quietly would keep serving somebody
	 * the operator has just cut off. */
	if (reload_peers(admin, &loaded)
	    != FZN_PERSIST_OK)
		return answer_text(reply, cap, FZN_REPLY_ERROR,
		                   "forgotten by the store, and the running peer set did not "
		                   "reload, so it is still served until a restart");
	admin->state->peers = admin->peers;
	admin->state->peer_count = loaded;
	return answer(reply, cap, FZN_REPLY_OK, (const char *)hex, hex_len);
}

/* THE CHAIN THIS NODE VOTES ON, sec 416: none when it is a root of the
 * estate, whose vote needs no chain and counts alone -- the genesis, or one
 * added since, sec 1758, which voted on the membership it had joined with
 * and could not be heard against an admin or another root; else its admin chain when it
 * holds one, since an admin's vote counts for any grantee; else the chain it
 * joined with. */
static const fzn_node_authority_t *voting_authority(fzn_node_admin_t *admin)
{
	const fzn_node_authority_t *chain;

	if (memcmp(admin->state->config.root, admin->id->pubkey, FZN_PUBKEY_LEN) == 0)
		return admin->authority;
	if (fzn_node_roots_identity_stands(admin->roots, admin->id->pubkey))
		return NULL;
	chain = fzn_node_admin_chain_view(admin->admin_chain);
	return chain ? chain : admin->authority;
}

/* Whether this node acts as a root now, by its own key or its identity. */
static int acts_as_root(fzn_node_admin_t *admin)
{
	const uint8_t *as = NULL;
	const fzn_sign_ops_t *sign = NULL;

	return admin->roots
	       && fzn_node_roots_acting(admin->roots, admin->id->pubkey, admin->id->sign, &as,
	                                &sign);
}

/* `revoke peer KEY [CUT|none]`. sec 497: the vote draws a line in KEY's act
 * log, and the answer says where -- `ok KEY keeping CUT` or `ok KEY keeping
 * nothing`.
 *
 * WITH NO CUT NAMED, a first vote keeps everything this node has seen KEY
 * do: the head of KEY's log as held here, or nothing when it holds none or
 * the log has forked. A later `revoke peer KEY` with no cut leaves the line
 * where it is, so asking again never widens it to whatever a thief has
 * logged since. A CUT, or `none`, moves the line of a vote already cast. */

/* WHETHER AN ACT STANDS AT OR BELOW A LINE in a key's stream, as this node's
 * journal holds it: what `fzn_node_settings_setter_within` asks of a vote's
 * line (sec 730). No line keeps nothing. */
struct line_of_key {
	struct fzn_node_journal *journal;
	const uint8_t *key;
	const uint8_t *line;
};

static int act_within_line(void *ctx, const uint8_t act[FZN_SUBJECT_LEN])
{
	const struct line_of_key *l = ctx;

	return l->line && fzn_node_journal_stands(l->journal, l->key, l->line, act);
}

/* AND ITS ADMIN CAPABILITY, sec 829: a key revoked as a member keeps any
 * admin grant it holds, a revocation naming one capability and a chain
 * judged per link, so `list grant` read a revoked device's admin grant as
 * standing and no vote reached it. So a vote against the member capability
 * is followed by one against admin, at the member vote's own line, when
 * the key holds admin. NULL when it stood or was not wanted, else the
 * words to say. */
static const char *vote_admin_too(fzn_node_admin_t *admin, const uint8_t grantee[FZN_PUBKEY_LEN],
                                  uint64_t now)
{
	static const uint8_t NOTHING[FZN_REVOCATION_ID_LEN] = { 0 };
	uint8_t held[FZN_REVOCATION_LEN], cut[FZN_REVOCATION_ID_LEN];
	const uint8_t *drawn = NULL;
	fzn_revocation_record_t rec;
	fzn_node_revoke_err_t rerr;

	if (!admin->state->config.has_admin || !admin->settings || !admin->settings->apply
	    || !fzn_node_apply_holds(admin->settings->apply, grantee,
	                             &admin->state->config.admin_capability))
		return NULL;
	if (fzn_node_issued_revocation(admin->store, grantee, held)
	    && fzn_revocation_open(held, sizeof(held), &rec) == FZN_CHAIN_OK
	    && memcmp(fzn_revocation_cut(rec), NOTHING, sizeof(NOTHING)) != 0) {
		memcpy(cut, fzn_revocation_cut(rec), sizeof(cut));
		drawn = cut;
	}
	rerr = fzn_node_revoke_beside_at(admin->roots, admin->id, admin->state->config.root,
	                                 voting_authority(admin),
	                                 &admin->state->config.admin_capability, grantee, now, drawn,
	                                 admin->revocations, admin->store);
	if (rerr != FZN_NODE_REVOKE_OK && rerr != FZN_NODE_REVOKE_ALREADY)
		return fzn_node_revoke_err_str(rerr);
	return NULL;
}

static size_t revoke_peer(fzn_node_admin_t *admin, const uint8_t *rest, size_t rest_len,
                          char *reply, size_t cap)
{
	static const char already[] = " already";
	static const char keeping[] = " keeping ";
	char detail[(FZN_PUBKEY_LEN * 2u) + sizeof(already) + sizeof(keeping)
	            + (FZN_REVOCATION_ID_LEN * 2u)];
	uint8_t grantee[FZN_PUBKEY_LEN], cut[FZN_REVOCATION_ID_LEN], held[FZN_REVOCATION_LEN];
	const uint8_t *hex = NULL, *line = NULL;
	size_t hex_len = 0, line_len = 0, at;
	const uint8_t *drawn = NULL;
	fzn_revocation_record_t rec;
	fzn_node_revoke_err_t rerr;
	uint64_t now;
	int named, marked = 0;

	if (!fzn_next_word(&rest, &rest_len, &hex, &hex_len)
	    || !unhex(hex, hex_len, grantee, sizeof(grantee)))
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a peer key");
	named = fzn_next_word(&rest, &rest_len, &line, &line_len);
	if (named && !(line_len == 4u && memcmp(line, "none", 4u) == 0)
	    && !unhex(line, line_len, cut, sizeof(cut)))
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a log entry id, nor none");
	if (named)
		drawn = (line_len == 4u && memcmp(line, "none", 4u) == 0) ? NULL : cut;
	else if (admin->roots && fzn_root_view_hand_cut(&admin->roots->view, grantee)) {
		/* MARKED LOST HERE: by the mark's own line, as its removal from those in charge
		 * is (`line_of`), and not its last act, which is the thief's. sec 1881. */
		memcpy(cut, fzn_root_view_hand_cut(&admin->roots->view, grantee), sizeof(cut));
		drawn = cut;
		marked = 1;
	} else if (admin->roots && fzn_node_roots_head(admin->roots, grantee, cut))
		drawn = cut;
	now = admin->state->clock ? admin->state->clock() : 0u;
	/* NO CUT NAMED OVER A LIVE VOTE leaves its line: `fzn_node_revoke_at`
	 * would move it to today's head, so the held vote answers `already`. */
	if (!named && fzn_node_issued_revocation(admin->store, grantee, held)
	    && fzn_revocation_open(held, sizeof(held), &rec) == FZN_CHAIN_OK
	    && !fzn_revocation_is_withdrawal(rec))
		rerr = FZN_NODE_REVOKE_ALREADY;
	/* A LINE DRAWN HERE THAT WOULD DROP WHAT THIS NODE HOLDS of the peer's,
	 * sec 730, as sec 721 found for a root's removal: a setting taken from
	 * reconciliation before its record reached this node's journal sits
	 * past the head held, so the vote would take it with the peer's later
	 * acts. A peer with no head here and no setting held -- a device that
	 * never wrote -- is voted with no line, which drops nothing. A named
	 * line, and `none`, are taken as said. */
	else if (!named && !marked && admin->settings && admin->roots && admin->roots->journal
	         && !fzn_node_settings_setter_within(
	                 admin->settings, grantee, act_within_line,
	                 &(struct line_of_key){ admin->roots->journal, grantee, drawn }))
		return answer_text(reply, cap, FZN_REPLY_ERROR,
		                   "a line at that peer's head as held here would drop a setting of "
		                   "its this node holds: ask again after a round, or name a line");
	else
		rerr = fzn_node_revoke_at(admin->roots, admin->id, admin->state->config.root,
		                          voting_authority(admin),
		                          &admin->state->config.remote_capability, grantee, now, drawn,
		                          admin->revocations, admin->store);
	if (rerr != FZN_NODE_REVOKE_OK && rerr != FZN_NODE_REVOKE_ALREADY)
		return answer_text(reply, cap, FZN_REPLY_ERROR, fzn_node_revoke_err_str(rerr));
	{
		const char *why = vote_admin_too(admin, grantee, now);

		if (why)
			return answer_text(reply, cap, FZN_REPLY_ERROR, why);
	}
	memcpy(detail, hex, hex_len);
	at = hex_len;
	if (rerr == FZN_NODE_REVOKE_ALREADY) {
		memcpy(detail + at, already, sizeof(already) - 1u);
		at += sizeof(already) - 1u;
	}
	/* THE LINE THE HELD VOTE DRAWS, read back rather than echoed. */
	memcpy(detail + at, keeping, sizeof(keeping) - 1u);
	at += sizeof(keeping) - 1u;
	if (fzn_node_issued_revocation(admin->store, grantee, held)
	    && fzn_revocation_open(held, sizeof(held), &rec) == FZN_CHAIN_OK) {
		static const uint8_t NOTHING[FZN_REVOCATION_ID_LEN] = { 0 };

		if (memcmp(fzn_revocation_cut(rec), NOTHING, sizeof(NOTHING)) == 0) {
			memcpy(detail + at, "nothing", 7u);
			at += 7u;
		} else {
			put_hex(detail + at, fzn_revocation_cut(rec), FZN_REVOCATION_ID_LEN);
			at += FZN_REVOCATION_ID_LEN * 2u;
		}
	}
	return answer(reply, cap, FZN_REPLY_OK, detail, at);
}

/* LOG THE GRANT THIS NODE JUST MADE TO `device`: the last hop of the chain
 * the peer set holds for it, under its grantor. sec 497: a device granted
 * by a member that is later revoked keeps its standing only if the grant
 * lies before the member's line, which needs the grant logged. 1 when
 * logged, or with no log. */
static int log_grant(fzn_node_admin_t *admin, const uint8_t device[FZN_PUBKEY_LEN])
{
	fzn_chain_hop_t hop;
	size_t i;

	if (!admin->roots)
		return 1;
	for (i = 0; i < admin->state->peer_count; i++) {
		const fzn_node_peer_t *p = &admin->state->peers[i];

		if (memcmp(p->sender, device, FZN_PUBKEY_LEN) != 0 || p->hop_count == 0u)
			continue;
		if (fzn_hop_open(p->hop_bytes[p->hop_count - 1u], FZN_HOP_LEN, &hop) != FZN_CHAIN_OK)
			return 0;
		return fzn_node_roots_log_signed(admin->roots, admin->store, admin->id->pubkey,
		                                 admin->id->sign, fzn_hop_grantor(hop),
		                                 (uint8_t)FZN_ROOT_ACT_GRANT,
		                                 p->hop_bytes[p->hop_count - 1u], FZN_HOP_LEN)
		       == FZN_NODE_ROOTS_OK;
	}
	return 0;
}

int fzn_node_admin_log_roster(void *ctx, const uint8_t *record, size_t len)
{
	fzn_node_admin_t *admin = (fzn_node_admin_t *)ctx;
	fzn_roster_record_t rec;

	if (!admin || !record || !admin->roots)
		return 1;
	/* UNDER ITS WRITER, root or member, sec 497. */
	if (fzn_roster_open(record, len, &rec) != FZN_ROSTER_OK)
		return 0;
	return fzn_node_roots_log_signed(admin->roots, admin->store, admin->id->pubkey,
	                                 admin->id->sign, fzn_roster_writer(rec),
	                                 (uint8_t)FZN_ROOT_ACT_ROSTER, record, len)
	       == FZN_NODE_ROOTS_OK;
}

/* ---- successions, sec 499 ---------------------------------------------- */

/* The line a vote against `old` draws: a cut named, `none`, or with neither
 * the one it was marked lost at here (sec 1869), else the head of `old`'s log
 * as held here (sec 497). 0 for a word that is neither an id nor `none`. */
static int line_of(fzn_node_admin_t *admin, const uint8_t old[FZN_PUBKEY_LEN],
                   const uint8_t *word, size_t word_len, uint8_t cut[FZN_REVOCATION_ID_LEN],
                   const uint8_t **drawn)
{
	*drawn = NULL;
	if (word && word_len == 4u && memcmp(word, "none", 4u) == 0)
		return 1;
	if (word) {
		if (!unhex(word, word_len, cut, FZN_REVOCATION_ID_LEN))
			return 0;
		*drawn = cut;
		return 1;
	}
	if (admin->roots && fzn_root_view_hand_cut(&admin->roots->view, old)) {
		memcpy(cut, fzn_root_view_hand_cut(&admin->roots->view, old), FZN_REVOCATION_ID_LEN);
		*drawn = cut;
	} else if (admin->roots && fzn_node_roots_head(admin->roots, old, cut)) {
		*drawn = cut;
	}
	return 1;
}

/* THE LINE A RE-KEY OF `old` DRAWS, sec 2223: as `line_of`, but with no word
 * and `old` voted out already, that vote's own. A new one at the head as held
 * now would let in what was signed with the key since it was taken, as
 * `revoke peer` never does (sec 497). */
static int rekey_line_of(fzn_node_admin_t *admin, const uint8_t old[FZN_PUBKEY_LEN], const uint8_t *word,
                         size_t word_len, uint8_t cut[FZN_REVOCATION_ID_LEN], const uint8_t **drawn)
{
	static const uint8_t NOTHING[FZN_REVOCATION_ID_LEN] = { 0 };
	uint8_t held[FZN_REVOCATION_LEN];
	fzn_revocation_record_t rec;

	if (word || !fzn_node_issued_revocation(admin->store, old, held)
	    || fzn_revocation_open(held, sizeof(held), &rec) != FZN_CHAIN_OK || fzn_revocation_is_withdrawal(rec))
		return line_of(admin, old, word, word_len, cut, drawn);
	memcpy(cut, fzn_revocation_cut(rec), FZN_REVOCATION_ID_LEN);
	*drawn = memcmp(cut, NOTHING, sizeof(NOTHING)) == 0 ? NULL : cut;
	ADMIN_LOG(admin, FLOG_NOTE,
	          "key %02x%02x%02x%02x is re-keyed at the line it was voted out by, record %02x%02x%02x%02x (zeros for "
	          "none): what it signed since is not kept", old[0], old[1], old[2], old[3], cut[0], cut[1], cut[2], cut[3]);
	return 1;
}

/* This node's vote against `old` at `drawn`, logged: what a re-key and a
 * confirmation of one both cast. NULL when it stood, else the words to say. */
static const char *vote_at(fzn_node_admin_t *admin, const uint8_t old[FZN_PUBKEY_LEN],
                           const uint8_t *drawn)
{
	fzn_node_revoke_err_t rerr;
	uint64_t now = admin->state->clock ? admin->state->clock() : 0u;

	rerr = fzn_node_revoke_at(admin->roots, admin->id, admin->state->config.root,
	                          voting_authority(admin), &admin->state->config.remote_capability,
	                          old, now, drawn, admin->revocations, admin->store);
	if (rerr != FZN_NODE_REVOKE_OK && rerr != FZN_NODE_REVOKE_ALREADY)
		return fzn_node_revoke_err_str(rerr);
	/* A RE-KEYED DEVICE'S OLD KEY CUT OFF WHOLE, its admin too (sec 829). */
	return vote_admin_too(admin, old, now);
}

/* `add succession OLD`: confirm the one succession of OLD this node holds,
 * and vote OLD revoked at its line. A fork -- two re-keys of OLD to
 * different keys -- is refused: confirming either takes a side the owner has
 * to take. */
static size_t confirm_succession(fzn_node_admin_t *admin, const uint8_t old[FZN_PUBKEY_LEN],
                                 const uint8_t *old_hex, size_t old_hex_len, char *reply,
                                 size_t cap)
{
	const fzn_succession_set_t *set = &admin->successions->set;
	const fzn_succession_t *found = NULL;
	char detail[(FZN_PUBKEY_LEN * 4u) + 16u];
	const char *why;
	fzn_node_revoke_err_t err;
	size_t i, at;

	for (i = 0; i < set->used; i++) {
		if (memcmp(set->entries[i].old, old, FZN_PUBKEY_LEN) != 0)
			continue;
		if (found && memcmp(found->new_key, set->entries[i].new_key, FZN_PUBKEY_LEN) != 0)
			return answer_text(reply, cap, FZN_REPLY_ERROR,
			                   "that key is re-keyed two ways; confirming either takes a side");
		found = &set->entries[i];
	}
	if (!found)
		return answer_text(reply, cap, FZN_REPLY_ERROR, "no succession of that key is held");
	err = fzn_node_confirm_act(admin->roots, admin->store, admin->id, admin->admin_chain,
	                           admin->state->config.root, found->id, admin->revocations);
	if (err != FZN_NODE_REVOKE_OK)
		return answer_text(reply, cap, FZN_REPLY_ERROR, fzn_node_revoke_err_str(err));
	{
		static const uint8_t NOTHING[FZN_REVOCATION_ID_LEN] = { 0 };
		int none = memcmp(found->cut, NOTHING, sizeof(NOTHING)) == 0;

		why = vote_at(admin, old, none ? NULL : found->cut);
	}
	if (why)
		return answer_text(reply, cap, FZN_REPLY_ERROR, why);
	memcpy(detail, old_hex, old_hex_len);
	at = old_hex_len;
	detail[at++] = ' ';
	put_hex(detail + at, found->new_key, FZN_PUBKEY_LEN);
	at += FZN_PUBKEY_LEN * 2u;
	{
		const char *state = fzn_succession_counts(set, (size_t)(found - set->entries),
		                                          admin->revocations,
		                                          admin->state->config.root)
		                            ? " counting"
		                            : " waiting";

		memcpy(detail + at, state, strlen(state));
		at += strlen(state);
	}
	return answer(reply, cap, FZN_REPLY_OK, detail, at);
}

/* WHETHER OLD'S GRANT HERE MAY BE PASSED ON, read from its pairing: a
 * member joined the estate on such a grant (sec 638), and its successor
 * needs the same to join in its place, sec 707. */
static int old_delegable(const fzn_node_admin_t *admin, const uint8_t old[FZN_PUBKEY_LEN])
{
	fzn_chain_hop_t hop;
	size_t i;

	for (i = 0; i < admin->state->peer_count; i++) {
		const fzn_node_peer_t *p = &admin->state->peers[i];

		if (memcmp(p->sender, old, FZN_PUBKEY_LEN) != 0 || p->hop_count == 0u)
			continue;
		return fzn_hop_open(p->hop_bytes[p->hop_count - 1u], FZN_HOP_LEN, &hop) == FZN_CHAIN_OK
		       && fzn_hop_delegable(hop);
	}
	return 0;
}

/* `add succession OLD PREKEY [CUT|none]`: RE-KEY a device. Pair the device's
 * new key from PREKEY, as `add peer` does; vote OLD revoked at the line; and
 * mint the succession OLD -> NEW at the same line. The answer is the new
 * device's card. In that order so that nothing is said about OLD until its
 * successor holds a grant, and each step that fails says which steps stood.
 * With one word, `add succession OLD` confirms another's re-key instead.
 *
 * `add succession OLD NEW [CUT|none]`, NEW a key in 64 hex (sec 1716): the
 * device already joined under NEW -- by an invite's code, as a person
 * setting up a new phone does -- so no pairing; NEW must be inside the
 * estate already, and the vote and the succession follow as above. */
static size_t add_succession(fzn_node_admin_t *admin, const uint8_t *rest, size_t rest_len,
                             char *reply, size_t cap)
{
	uint8_t old[FZN_PUBKEY_LEN], record_bytes[FZN_PREKEY_LEN_TOTAL],
	        cut[FZN_REVOCATION_ID_LEN];
	const uint8_t *old_hex = NULL, *prekey_hex = NULL, *line = NULL, *drawn = NULL;
	size_t old_len = 0, prekey_len = 0, line_len = 0, len;
	const uint8_t *detail = NULL;
	size_t detail_len = 0;
	fzn_prekey_record_t record;
	fzn_node_revoke_err_t serr;
	const char *why;

	if (!admin->successions || !admin->revocations)
		return answer_text(reply, cap, FZN_REPLY_ERROR, "this node keeps no successions");
	if (!fzn_next_word(&rest, &rest_len, &old_hex, &old_len)
	    || !unhex(old_hex, old_len, old, sizeof(old)))
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a peer key");
	if (!fzn_next_word(&rest, &rest_len, &prekey_hex, &prekey_len))
		return confirm_succession(admin, old, old_hex, old_len, reply, cap);
	/* THE LINE'S WORD READ FIRST, NULL for none: read among the arguments of the
	 * call that takes it, its length was passed before it was known. */
	if (!fzn_next_word(&rest, &rest_len, &line, &line_len))
		line = NULL;
	/* A SUCCESSOR ALREADY JOINED, sec 1716: named by its key. */
	if (prekey_len == 2u * FZN_PUBKEY_LEN) {
		uint8_t successor[FZN_PUBKEY_LEN];

		if (!unhex(prekey_hex, prekey_len, successor, sizeof(successor)))
			return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a key, nor a prekey record");
		if (memcmp(successor, old, FZN_PUBKEY_LEN) == 0)
			return answer_text(reply, cap, FZN_REPLY_MALFORMED, "a key is not its own successor");
		if (!fzn_node_admin_is_member(admin, successor))
			return answer_text(reply, cap, FZN_REPLY_DENIED,
			                   "that key has not joined this estate; join it first, or give its prekey");
		if (!rekey_line_of(admin, old, line, line_len, cut, &drawn))
			return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a log entry id, nor none");
		why = vote_at(admin, old, drawn);
		if (why) {
			static char said[160];

			snprintf(said, sizeof(said), "the old key is not revoked: %s", why);
			return answer_text(reply, cap, FZN_REPLY_ERROR, said);
		}
		serr = fzn_node_succession_issue(admin->successions, admin->roots, admin->store, admin->id,
		                                 admin->admin_chain, admin->revocations,
		                                 admin->state->config.root, old, successor, drawn, NULL);
		if (serr != FZN_NODE_REVOKE_OK) {
			static char said[160];

			snprintf(said, sizeof(said), "the old key is revoked, and the succession was not: %s",
			         fzn_node_revoke_err_str(serr));
			return answer_text(reply, cap, FZN_REPLY_ERROR, said);
		}
		return answer_text(reply, cap, FZN_REPLY_OK, NULL);
	}
	if (!unhex(prekey_hex, prekey_len, record_bytes, sizeof(record_bytes))
	    || fzn_prekey_open(record_bytes, sizeof(record_bytes), &record) != FZN_PREKEY_OK)
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a prekey record");
	if (memcmp(record.host, old, FZN_PUBKEY_LEN) == 0)
		return answer_text(reply, cap, FZN_REPLY_MALFORMED,
		                   "a key is not its own successor");
	if (!rekey_line_of(admin, old, line, line_len, cut, &drawn))
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a log entry id, nor none");

	/* THE NEW KEY'S GRANT FIRST, answered with its card -- one it may pass
	 * on where OLD's could be, so a member's successor joins as OLD did. */
	{
		static uint8_t text[(2u * FZN_PREKEY_LEN_TOTAL) + 10u];

		if (prekey_len > 2u * FZN_PREKEY_LEN_TOTAL)
			return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a prekey record");
		memcpy(text, prekey_hex, prekey_len);
		len = prekey_len;
		if (old_delegable(admin, old)) {
			memcpy(text + len, " delegable", 10u);
			len += 10u;
		}
		len = add_peer(admin, text, len, reply, cap);
	}
	if (fzn_reply_of((const uint8_t *)reply, len, &detail, &detail_len) != FZN_REPLY_OK)
		return len;
	why = vote_at(admin, old, drawn);
	if (why) {
		static char said[160];

		snprintf(said, sizeof(said), "the new key is paired, and the old is not revoked: %s",
		         why);
		return answer_text(reply, cap, FZN_REPLY_ERROR, said);
	}
	serr = fzn_node_succession_issue(admin->successions, admin->roots, admin->store, admin->id,
	                                 admin->admin_chain, admin->revocations,
	                                 admin->state->config.root, old, record.host, drawn,
	                                 NULL);
	if (serr != FZN_NODE_REVOKE_OK) {
		static char said[160];

		snprintf(said, sizeof(said),
		         "the new key is paired and the old revoked, and the succession was not: %s",
		         fzn_node_revoke_err_str(serr));
		return answer_text(reply, cap, FZN_REPLY_ERROR, said);
	}
	return len;
}

/* `list succession [FROM]`: `ok TOTAL FROM OLD>NEW,STATE ...`, paged as
 * `list peer` is. STATE is `counting`, or `waiting` for confirmations. */
/* HOW MANY VOTES STAND against `grantee`. */
static size_t votes_standing(const fzn_revocation_store_t *store, const uint8_t grantee[FZN_PUBKEY_LEN])
{
	size_t i, n = 0;

	for (i = 0; i < store->used; i++)
		n += !store->entries[i].withdrawn && memcmp(store->entries[i].grantee, grantee, FZN_PUBKEY_LEN) == 0;
	return n;
}

/* `from N`, a place in the whole list. */
static int vote_from(const uint8_t *rest, size_t rest_len, size_t *from)
{
	const uint8_t *word = NULL, *number = NULL;
	size_t word_len = 0, number_len = 0, i;

	if (!fzn_next_word(&rest, &rest_len, &word, &word_len) || word_len != 4u || memcmp(word, "from", 4u) != 0
	    || !fzn_next_word(&rest, &rest_len, &number, &number_len) || rest_len || !number_len || number_len > 9u)
		return 0;
	for (i = 0, *from = 0; i < number_len; i++) {
		if (number[i] < '0' || number[i] > '9')
			return 0;
		*from = *from * 10u + (size_t)(number[i] - '0');
	}
	return 1;
}

/* THE VOTES THIS NODE HOLDS AGAINST A KEY, sec 737: `list vote KEY` answers
 * `ok K N ISSUER,STATE ...`, K the estate's k and N the votes held, each
 * its issuer and `standing` or `withdrawn`. A k-of-n revocation in progress
 * could not be seen anywhere: two voters each holding their vote and a
 * grant still standing at the root said nothing of which vote it lacked. */
/* EVERY VOTE THIS NODE HOLDS, sec 1023: `list vote` with no key answers `ok K N
 * GRANTEE,ISSUER,STATE ...`, the vote's subject first. What a governance view
 * shows as the votes waiting: `list vote KEY` needs the key it is asked about,
 * and a person looking for what is in progress has none to ask. */
/* `list vote [from N]`, sec 2420: a reply holds seven, and an estate of two votes a removal
 * has more by its fourth, so the eighth -- the one a person was to add theirs to -- was not
 * listed anywhere. THOSE STILL SHORT OF k FIRST, then the rest. */
static size_t list_all_votes(fzn_node_admin_t *admin, size_t from, char *reply, size_t cap)
{
	static char detail[FZN_REPLY_MAX];
	size_t limit = fzn_reply_ok_room(cap), at, i, k, pass, n = 0;
	const fzn_revocation_store_t *store = admin->revocations;
	int w;

	if (!store)
		return answer_text(reply, cap, FZN_REPLY_ERROR, "this node keeps no revocations");
	k = store->quorum ? store->quorum : 1u;
	w = snprintf(detail, sizeof(detail), "%zu %zu", k, store->used);
	if (w < 0 || (size_t)w >= sizeof(detail))
		return 0;
	at = (size_t)w;
	for (i = 0, pass = 0; pass < 2u; i++) {
		const fzn_revocation_t *e = &store->entries[i];
		const char *state;

		if (i >= store->used) {
			pass++;
			i = SIZE_MAX;
			continue;
		}
		if ((votes_standing(store, e->grantee) >= k) != (pass == 1u) || n++ < from)
			continue;
		state = e->withdrawn ? ",withdrawn" : ",standing";
		if (at + 2u + (FZN_PUBKEY_LEN * 4u) + strlen(state) > limit)
			break;
		detail[at++] = ' ';
		put_hex(detail + at, e->grantee, FZN_PUBKEY_LEN);
		at += FZN_PUBKEY_LEN * 2u;
		detail[at++] = ',';
		put_hex(detail + at, e->issuer, FZN_PUBKEY_LEN);
		at += FZN_PUBKEY_LEN * 2u;
		memcpy(detail + at, state, strlen(state));
		at += strlen(state);
	}
	return answer(reply, cap, FZN_REPLY_OK, detail, at);
}

/* THE ESTATE'S ROOTS, sec 1023: `list root` answers `ok K N KEY[,acting] ...`,
 * each root that stands once, `acting` on the one this node acts as. No verb
 * read them: `add root` and `remove root` changed a set nobody could see, and
 * `set quorum` a k nobody could read back. `list root from N`, sec 2440: a reply holds
 * thirteen, and the fourteenth of those in charge was said nowhere. */
static size_t list_roots(fzn_node_admin_t *admin, size_t from, char *reply, size_t cap)
{
	static char detail[FZN_REPLY_MAX];
	static uint8_t (*keys)[FZN_PUBKEY_LEN];
	static size_t keys_cap;
	size_t limit = fzn_reply_ok_room(cap), at, i, j, n, got, k;
	const uint8_t *acting = NULL;
	const fzn_sign_ops_t *sign = NULL;
	int w;

	if (fzn_node_roots_standing_most(admin->roots) > keys_cap) {
		uint8_t (*grown)[FZN_PUBKEY_LEN] =
		        realloc(keys, fzn_node_roots_standing_most(admin->roots) * sizeof(*keys));

		if (!grown)
			return answer_text(reply, cap, FZN_REPLY_ERROR, "out of memory");
		keys = grown;
		keys_cap = fzn_node_roots_standing_most(admin->roots);
	}
	got = fzn_node_roots_standing(admin->roots, keys, keys_cap);
	/* EACH ONCE: a root removed and added again is named once per add. */
	for (i = 0, n = 0; i < got; i++) {
		for (j = 0; j < n && memcmp(keys[j], keys[i], FZN_PUBKEY_LEN) != 0; j++)
			;
		if (j == n)
			memmove(keys[n++], keys[i], FZN_PUBKEY_LEN);
	}
	(void)fzn_node_roots_acting(admin->roots, admin->id->pubkey, admin->id->sign, &acting,
	                            &sign);
	k = admin->revocations && admin->revocations->quorum ? admin->revocations->quorum : 1u;
	w = snprintf(detail, sizeof(detail), "%zu %zu", k, n);
	if (w < 0 || (size_t)w >= sizeof(detail))
		return 0;
	at = (size_t)w;
	for (i = from; i < n; i++) {
		int is_acting = acting && memcmp(acting, keys[i], FZN_PUBKEY_LEN) == 0;

		if (at + 1u + (FZN_PUBKEY_LEN * 2u) + 7u > limit)
			break;
		detail[at++] = ' ';
		put_hex(detail + at, keys[i], FZN_PUBKEY_LEN);
		at += FZN_PUBKEY_LEN * 2u;
		if (is_acting) {
			memcpy(detail + at, ",acting", 7u);
			at += 7u;
		}
		/* A MACHINE'S OWN KEY, whose changes alone wait a week (sec 1939). */
		if (admin->roots->trusted.now && fzn_trusted_set_fallback(admin->roots->trusted.now, keys[i]) && at + 9u <= limit) {
			memcpy(detail + at, ",fallback", 9u);
			at += 9u;
		}
	}
	return answer(reply, cap, FZN_REPLY_OK, detail, at);
}

static size_t list_votes(fzn_node_admin_t *admin, const uint8_t *rest, size_t rest_len,
                         char *reply, size_t cap)
{
	static char detail[FZN_REPLY_MAX];
	size_t limit = fzn_reply_ok_room(cap), at, i, n = 0, k;
	const fzn_revocation_store_t *store = admin->revocations;
	uint8_t key[FZN_PUBKEY_LEN];
	const uint8_t *hex = NULL;
	size_t hex_len = 0;
	int w;

	if (!store)
		return answer_text(reply, cap, FZN_REPLY_ERROR, "this node keeps no revocations");
	if (!fzn_next_word(&rest, &rest_len, &hex, &hex_len) || rest_len
	    || !unhex(hex, hex_len, key, sizeof(key)))
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "list vote KEY");
	for (i = 0; i < store->used; i++)
		n += memcmp(store->entries[i].grantee, key, FZN_PUBKEY_LEN) == 0;
	k = store->quorum ? store->quorum : 1u;
	w = snprintf(detail, sizeof(detail), "%zu %zu", k, n);
	if (w < 0 || (size_t)w >= sizeof(detail))
		return 0;
	at = (size_t)w;
	for (i = 0; i < store->used; i++) {
		const fzn_revocation_t *e = &store->entries[i];
		const char *state = e->withdrawn ? ",withdrawn" : ",standing";

		if (memcmp(e->grantee, key, FZN_PUBKEY_LEN) != 0)
			continue;
		if (at + 1u + (FZN_PUBKEY_LEN * 2u) + strlen(state) > limit)
			break;
		detail[at++] = ' ';
		put_hex(detail + at, e->issuer, FZN_PUBKEY_LEN);
		at += FZN_PUBKEY_LEN * 2u;
		memcpy(detail + at, state, strlen(state));
		at += strlen(state);
	}
	return answer(reply, cap, FZN_REPLY_OK, detail, at);
}

static size_t list_successions(fzn_node_admin_t *admin, const uint8_t *from_text,
                               size_t from_len, char *reply, size_t cap)
{
	static char detail[FZN_REPLY_MAX];
	size_t limit = fzn_reply_ok_room(cap);
	const fzn_succession_set_t *set;
	size_t from = 0, at, i;
	int n;

	if (!admin->successions)
		return answer_text(reply, cap, FZN_REPLY_ERROR, "this node keeps no successions");
	set = &admin->successions->set;
	for (i = 0; i < from_len; i++) {
		if (from_text[i] < '0' || from_text[i] > '9' || from > (1u << 30))
			return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a succession index");
		from = (from * 10u) + (size_t)(from_text[i] - '0');
	}
	if (from > set->used)
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "past the last succession");
	n = snprintf(detail, sizeof(detail), "%zu %zu", set->used, from);
	if (n < 0 || (size_t)n >= sizeof(detail))
		return 0;
	at = (size_t)n;
	for (i = from; i < set->used; i++) {
		int counts = fzn_succession_counts(set, i, admin->revocations,
		                                   admin->state->config.root);
		const char *state = counts ? ",counting" : ",waiting";
		size_t need = 2u + (FZN_PUBKEY_LEN * 4u) + strlen(state);

		if (at + need > limit)
			break;
		detail[at++] = ' ';
		put_hex(detail + at, set->entries[i].old, FZN_PUBKEY_LEN);
		at += FZN_PUBKEY_LEN * 2u;
		detail[at++] = '>';
		put_hex(detail + at, set->entries[i].new_key, FZN_PUBKEY_LEN);
		at += FZN_PUBKEY_LEN * 2u;
		memcpy(detail + at, state, strlen(state));
		at += strlen(state);
	}
	return answer(reply, cap, FZN_REPLY_OK, detail, at);
}

/* `add root KEY` and `remove root KEY [CUT|none]`: change the estate's
 * roots as this node's acting root. sec 409. A removal keeps the removed
 * root's acts to its CUT; with none named, to its head as held here, as a
 * vote's line is drawn (sec 497), and with `none` keeps nothing -- where no
 * cut at all once kept nothing, and removing a lost genesis took every grant
 * it ever made with it, sec 707. */
_Static_assert(FZN_ROOT_ACT_ID_LEN == FZN_REVOCATION_ID_LEN,
               "a removal's cut is drawn as a vote's is");
static size_t change_root(fzn_node_admin_t *admin, int remove, const uint8_t *text,
                          size_t text_len, char *reply, size_t cap)
{
	uint8_t subject[FZN_PUBKEY_LEN], cut[FZN_ROOT_ACT_ID_LEN];
	const uint8_t *drawn = NULL, *word = NULL, *rest = text, *key = NULL;
	fzn_node_roots_err_t err;
	size_t rest_len = text_len, key_len = 0, word_len = 0;

	if (!fzn_next_word(&rest, &rest_len, &key, &key_len)
	    || !unhex(key, key_len, subject, sizeof(subject)))
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a root key");
	if (rest_len && (!remove || !fzn_next_word(&rest, &rest_len, &word, &word_len) || rest_len))
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a cut");
	if (remove && !line_of(admin, subject, word, word_len, cut, &drawn))
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a cut");
	/* UNDER A HALT, at the line the halt drew, sec 1931: what was done in the silence counted
	 * for nothing, and its taking out is not to keep it. */
	if (remove && !word && fzn_node_roots_halt_cut(admin->roots, subject, cut))
		drawn = cut;
	/* NO CUT NAMED AND NONE TO DRAW -- the root's head not held here, or its
	 * stream forked -- is refused, not taken as `none`. Taken as `none`, a
	 * removal kept none of the root's acts, among them the very add that
	 * made this node a root: live_estate's phase f lost A2's standing that
	 * way, A2 writing as an admin straight after (sec 721). `none` says so
	 * when it is meant. */
	if (remove && !word && !drawn)
		return answer_text(reply, cap, FZN_REPLY_ERROR,
		                   "this node holds no head of that root's acts to cut at: "
		                   "name a cut, or none");
	/* AND A HEAD THAT FALLS BELOW AN ACT THIS NODE COUNTS is refused too:
	 * the set took the act as an object before the journal held its record
	 * (sec 721). A round brings the record, and the removal can be asked
	 * again; a named cut is the user's own line and is taken as said. */
	if (remove && !word && drawn && !fzn_root_view_hand_cut(&admin->roots->view, subject)
	    && !fzn_node_roots_cut_keeps(admin->roots, subject, drawn))
		return answer_text(reply, cap, FZN_REPLY_ERROR,
		                   "the cut at that root's head as held here would drop an act of "
		                   "its this node counts: ask again after a round, or name a cut");
	/* PUT OUT BY IT, this host answers from before that, sec 1868: at the head, the
	 * theft itself would be kept. */
	if (remove && !word && !fzn_root_view_hand_cut(&admin->roots->view, subject) && !fzn_node_roots_halted(admin->roots, NULL)
	    && !fzn_node_roots_identity_stands(admin->roots, admin->id->pubkey)
	    && fzn_node_roots_member(admin->roots, admin->id->pubkey)) {
		size_t dropped = 0, removals = 0;

		if (fzn_node_roots_lost_cut(admin->roots, subject, admin->id->pubkey, 0u, cut, &dropped, &removals))
			drawn = cut;
	}
	err = fzn_node_roots_change(admin->roots, admin->store, admin->id->pubkey, admin->id->sign,
	                            remove, subject, drawn);
	if (err != FZN_NODE_ROOTS_OK)
		return answer_text(reply, cap, FZN_REPLY_ERROR, fzn_node_roots_err_str(err));
	/* SIGNED, AND IN CHARGE STILL, sec 2026: the estate's k wants more of those in charge to
	 * sign. `ok KEY waiting N`, N how many more; `ok KEY` was read as out. Put in and not yet in
	 * charge, sec 2034, the same. */
	if (remove ? fzn_node_roots_in_charge(admin->roots, subject) : fzn_node_trusted_in_wants(&admin->roots->trusted, subject) > 0) {
		char detail[2u * FZN_PUBKEY_LEN + 32u];
		/* AND PUT IN, sec 2034: `ok KEY` was read as in charge, and the window said "is a root". */
		const size_t wants = remove ? fzn_node_trusted_out_wants(&admin->roots->trusted, subject, NULL, NULL)
		                            : fzn_node_trusted_in_wants(&admin->roots->trusted, subject);
		const int w = snprintf(detail, sizeof(detail), "%.*s waiting %zu", (int)key_len, (const char *)key,
		                       wants ? wants : 1u);

		if (w > 0 && (size_t)w < sizeof(detail))
			return answer(reply, cap, FZN_REPLY_OK, detail, (size_t)w);
	}
	return answer(reply, cap, FZN_REPLY_OK, (const char *)key, key_len);
}

/* `list lost [FROM]`: `ok FROM SHOWN MORE KEY,AT,KEPT|none ...`, every key
 * marked lost here, AT in seconds since 1970. sec 1831. */
static size_t list_lost(fzn_node_admin_t *admin, const uint8_t *from_text, size_t from_len,
                        char *reply, size_t cap)
{
	static char detail[FZN_REPLY_MAX];
	static const uint8_t NONE[FZN_ROOT_ACT_ID_LEN];
	const fzn_node_roots_t *roots = admin->roots;
	const size_t limit = fzn_reply_ok_room(cap);
	size_t from = 0, at = 0, i;
	char head[72];
	int head_len;

	for (i = 0; i < from_len; i++) {
		if (from_text[i] < '0' || from_text[i] > '9' || from > (1u << 30))
			return answer_text(reply, cap, FZN_REPLY_MALFORMED, "list lost [FROM]");
		from = (from * 10u) + (size_t)(from_text[i] - '0');
	}
	for (i = from; i < roots->hands_used; i++) {
		char when[32];
		const int none = memcmp(roots->hands[i].cut, NONE, sizeof(NONE)) == 0;
		const int w = snprintf(when, sizeof(when), ",%llu,",
		                       (unsigned long long)(roots->hands_at_us[i] / 1000000u));

		if (sizeof(head) + at + 1u + (4u * FZN_PUBKEY_LEN) + (size_t)w > limit)
			break;
		detail[at++] = ' ';
		put_hex(detail + at, roots->hands[i].key, FZN_PUBKEY_LEN);
		at += 2u * FZN_PUBKEY_LEN;
		memcpy(detail + at, when, (size_t)w);
		at += (size_t)w;
		if (none) {
			memcpy(detail + at, "none", 4u);
			at += 4u;
		} else {
			put_hex(detail + at, roots->hands[i].cut, FZN_ROOT_ACT_ID_LEN);
			at += 2u * FZN_ROOT_ACT_ID_LEN;
		}
	}
	/* HOW MANY WERE SHOWN is known only now: the head goes in before them. */
	if (from > roots->hands_used)
		i = from;
	head_len = snprintf(head, sizeof(head), "%zu %zu %d", from, i - from, i < roots->hands_used);
	memmove(detail + head_len, detail, at);
	memcpy(detail, head, (size_t)head_len);
	return answer(reply, cap, FZN_REPLY_OK, detail, at + (size_t)head_len);
}

/* `add lost KEY [none|since=SECONDS|CUT]`: KEY's device is lost or stolen, by
 * the word of the person at this host (sec 1831). Its acts are kept to
 * `fzn_node_roots_lost_cut`'s line, to what SECONDS since 1970 says of it, to
 * CUT, or not at all; with nothing said and KEY marked already, the line and
 * the time it has are kept (sec 2223). `ok KEY KEPT|none DROPPED REMOVALS ROOTS HERE`: the acts
 * let go of, the removals of other roots kept, how many roots stand here now,
 * and `acting` or `-` for whether this host is one. `remove lost KEY`: found,
 * `ok KEY ROOTS HERE`. */
static size_t change_lost(fzn_node_admin_t *admin, int found, const uint8_t *text, size_t text_len,
                          char *reply, size_t cap)
{
	static const uint8_t NONE[FZN_ROOT_ACT_ID_LEN];
	static const char SINCE[] = "since=";
	fzn_node_roots_t *roots = admin->roots;
	uint8_t key[FZN_PUBKEY_LEN], cut[FZN_ROOT_ACT_ID_LEN];
	const uint8_t *rest = text, *hex = NULL, *word = NULL, *acting = NULL;
	const fzn_sign_ops_t *sign = NULL;
	size_t rest_len = text_len, hex_len = 0, word_len = 0, dropped = 0, removals = 0, n = 0, i, j, at;
	char detail[(4u * FZN_PUBKEY_LEN) + 96u];
	fzn_node_roots_err_t err;
	uint64_t since_ms = 0;
	int named = 0;
	const uint8_t *marked;

	if (!fzn_next_word(&rest, &rest_len, &hex, &hex_len) || !unhex(hex, hex_len, key, sizeof(key))
	    || (rest_len && (found || !fzn_next_word(&rest, &rest_len, &word, &word_len) || rest_len)))
		return answer_text(reply, cap, FZN_REPLY_MALFORMED,
		                   found ? "remove lost KEY" : "add lost KEY [none|since=SECONDS|CUT]");
	if (found) {
		err = fzn_node_roots_found(roots, admin->store, key);
		if (err != FZN_NODE_ROOTS_OK)
			return answer_text(reply, cap, FZN_REPLY_ERROR,
			                   err == FZN_NODE_ROOTS_REFUSED ? "that key is not marked lost here"
			                                                 : fzn_node_roots_err_str(err));
	} else {
		if (fzn_ct_memeq(key, admin->id->pubkey, FZN_PUBKEY_LEN)
		    || (roots->key_held && fzn_ct_memeq(key, roots->key, FZN_PUBKEY_LEN)))
			return answer_text(reply, cap, FZN_REPLY_ERROR,
			                   "that key is this host's own: mark it on your other devices");
		memset(cut, 0, sizeof(cut));
		if (word && word_len == 4u && memcmp(word, "none", 4u) == 0) {
			named = 1;
		} else if (word && word_len > sizeof(SINCE) - 1u && word_len < sizeof(SINCE) + 12u
		           && memcmp(word, SINCE, sizeof(SINCE) - 1u) == 0) {
			for (i = sizeof(SINCE) - 1u; i < word_len; i++) {
				if (word[i] < '0' || word[i] > '9')
					return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a time");
				since_ms = (since_ms * 10u) + (uint64_t)(word[i] - '0');
			}
			if (!since_ms)
				return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a time");
			since_ms *= 1000u;
		} else if (word) {
			if (!unhex(word, word_len, cut, sizeof(cut)))
				return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a cut");
			named = 1;
		}
		/* PRESSED AGAIN, or sent again by a caller that heard no answer: a line drawn
		 * anew would be at the last act held by now, which is the thief's. */
		marked = word ? NULL : fzn_root_view_hand_cut(&roots->view, key);
		if (marked) {
			memcpy(cut, marked, sizeof(cut));
			fzn_node_roots_lost_past(roots, key, cut, &dropped, &removals);
			ADMIN_LOG(admin, FLOG_NOTE,
			          "key %02x%02x%02x%02x is marked lost here already: its line stays at record "
			          "%02x%02x%02x%02x (zeros for none), %zu act(s) past it", key[0], key[1], key[2], key[3],
			          cut[0], cut[1], cut[2], cut[3], dropped);
			named = 1;
		}
		if (!named
		    && !fzn_node_roots_lost_cut(roots, key, admin->id->pubkey, since_ms, cut, &dropped, &removals))
			return answer_text(reply, cap, FZN_REPLY_ERROR,
			                   "that key has been used in two places, so none of its acts is known "
			                   "to be its owner's: say none, or name a cut");
		/* A ROOT'S ACT COUNTED HERE BEFORE ITS RECORD ARRIVED (sec 721) would
		 * fall with the line at the last one held: asked again after a
		 * round, as `remove root` is. `none` says so when it is meant. */
		if (!named && !dropped && !fzn_node_roots_cut_keeps(roots, key, cut))
			return answer_text(reply, cap, FZN_REPLY_ERROR,
			                   "this host does not hold that root's own record of acts it counts: "
			                   "ask again after a round, or say none");
		err = marked ? FZN_NODE_ROOTS_OK : fzn_node_roots_lost(roots, admin->store, key, cut, (admin->state->clock ? admin->state->clock() * 1000000u : 0u));
		if (err != FZN_NODE_ROOTS_OK)
			return answer_text(reply, cap, FZN_REPLY_ERROR, fzn_node_roots_err_str(err));
	}
	/* WHAT STANDS NOW, each root once: by the set each is named once, by the root log
	 * once an add. */
	if (roots->trusted.now) {
		for (i = 0; i < roots->trusted.now->member_count; i++)
			n += (size_t)fzn_node_roots_stands(roots, roots->trusted.now->members + i * FZN_PUBKEY_LEN);
	}
	for (i = 0; !roots->trusted.now && i <= roots->set.used; i++) {
		const uint8_t *r = i ? roots->set.changes[i - 1u].subject : roots->set.genesis;

		if (!fzn_node_roots_stands(roots, r))
			continue;
		for (j = 0; j < i; j++)
			if (fzn_ct_memeq(j ? roots->set.changes[j - 1u].subject : roots->set.genesis, r,
			                 FZN_PUBKEY_LEN))
				break;
		n += j == i;
	}
	put_hex(detail, key, FZN_PUBKEY_LEN);
	at = 2u * FZN_PUBKEY_LEN;
	if (!found) {
		detail[at++] = ' ';
		if (memcmp(cut, NONE, sizeof(NONE)) == 0) {
			memcpy(detail + at, "none", 4u);
			at += 4u;
		} else {
			put_hex(detail + at, cut, sizeof(cut));
			at += 2u * sizeof(cut);
		}
		at += (size_t)snprintf(detail + at, sizeof(detail) - at, " %zu %zu", dropped, removals);
	}
	at += (size_t)snprintf(detail + at, sizeof(detail) - at, " %zu %s", n,
	                       fzn_node_roots_acting(roots, admin->id->pubkey, admin->id->sign, &acting, &sign)
	                               ? "acting"
	                               : "-");
	return answer(reply, cap, FZN_REPLY_OK, detail, at);
}

/* `remove revocation KEY`: undo this node's revocation of KEY (sec 386). The
 * grantee's grant is honoured again from the next frame; a device whose peer
 * record was also removed still has to be paired again to be served. */
static size_t unrevoke_peer(fzn_node_admin_t *admin, const uint8_t *hex, size_t hex_len,
                            char *reply, size_t cap)
{
	uint8_t grantee[FZN_PUBKEY_LEN];
	fzn_node_revoke_err_t rerr;
	uint64_t now;

	if (!unhex(hex, hex_len, grantee, sizeof(grantee)))
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a peer key");
	now = admin->state->clock ? admin->state->clock() : 0u;
	rerr = fzn_node_unrevoke(admin->roots, admin->id, admin->state->config.root,
	                         voting_authority(admin), grantee, now, admin->revocations,
	                         admin->store);
	if (rerr != FZN_NODE_REVOKE_OK)
		return answer_text(reply, cap, FZN_REPLY_ERROR, fzn_node_revoke_err_str(rerr));
	/* AND THE ADMIN VOTE BESIDE IT, sec 829, where one is held in force. */
	if (admin->state->config.has_admin) {
		uint8_t held[FZN_REVOCATION_LEN];
		fzn_revocation_record_t rec;

		if (fzn_node_issued_revocation_beside(admin->store,
		                                      &admin->state->config.admin_capability, grantee,
		                                      held)
		    && fzn_revocation_open(held, sizeof(held), &rec) == FZN_CHAIN_OK
		    && !fzn_revocation_is_withdrawal(rec)) {
			rerr = fzn_node_unrevoke_beside(admin->roots, admin->id, admin->state->config.root,
			                                voting_authority(admin),
			                                &admin->state->config.admin_capability, grantee,
			                                now, admin->revocations, admin->store);
			if (rerr != FZN_NODE_REVOKE_OK)
				return answer_text(reply, cap, FZN_REPLY_ERROR,
				                   fzn_node_revoke_err_str(rerr));
		}
	}
	return answer(reply, cap, FZN_REPLY_OK, (const char *)hex, hex_len);
}

/* `grant admin KEY`: KEY's whole admin chain, as `h` items. sec 416. */
static size_t grant_admin(fzn_node_admin_t *admin, const uint8_t *hex, size_t hex_len,
                          char *reply, size_t cap)
{
	static uint8_t chain[FZN_CHAIN_MAX_HOPS][FZN_HOP_LEN];
	static char detail[FZN_REPLY_MAX];
	uint8_t grantee[FZN_PUBKEY_LEN];
	fzn_node_revoke_err_t err;
	size_t n = 0, i, at = 0;

	if (!unhex(hex, hex_len, grantee, sizeof(grantee)))
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a key");
	/* REFUSED BEFORE ANYTHING IS MINTED when the chain could not fit: a
	 * root's grant is one hop, an admin's its own chain and one more. */
	if (admin->admin_chain && admin->admin_chain->hop_count + 1u > ADMIN_CHAIN_HOPS
	    && !acts_as_root(admin))
		return answer_text(reply, cap, FZN_REPLY_ERROR,
		                   "this node's admin chain is too deep for one reply line");
	err = fzn_node_admin_grant(admin->roots, admin->store, admin->id, admin->admin_chain,
	                           &admin->state->config.admin_capability, grantee,
	                           admin->state->clock ? admin->state->clock() : 0u, chain, &n);
	if (err != FZN_NODE_REVOKE_OK)
		return answer_text(reply, cap, FZN_REPLY_ERROR, fzn_node_revoke_err_str(err));
	for (i = 0; i < n; i++) {
		detail[at++] = i ? ' ' : 'h';
		if (i)
			detail[at++] = 'h';
		put_hex(detail + at, chain[i], FZN_HOP_LEN);
		at += FZN_HOP_LEN * 2u;
	}
	return answer(reply, cap, FZN_REPLY_OK, detail, at);
}

/* `grant retention KEY`: the retention capability to KEY, sec 567, one hop
 * minted and logged by this node acting as a root, and so carried to every
 * member by the journal. A ROOT'S ALONE: an admin's chain is for the admin
 * capability, and a hop of another capability under it would verify for
 * neither. */
static size_t grant_retention(fzn_node_admin_t *admin, const uint8_t *hex, size_t hex_len,
                              char *reply, size_t cap)
{
	uint8_t chain[FZN_CHAIN_MAX_HOPS][FZN_HOP_LEN];
	char detail[1u + FZN_HOP_LEN * 2u];
	uint8_t grantee[FZN_PUBKEY_LEN];
	fzn_node_revoke_err_t err;
	size_t n = 0;

	if (!unhex(hex, hex_len, grantee, sizeof(grantee)))
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a key");
	err = fzn_node_admin_grant(admin->roots, admin->store, admin->id, NULL,
	                           &admin->state->config.retention_capability, grantee,
	                           admin->state->clock ? admin->state->clock() : 0u, chain, &n);
	if (err != FZN_NODE_REVOKE_OK)
		return answer_text(reply, cap, FZN_REPLY_ERROR, fzn_node_revoke_err_str(err));
	if (n != 1u)
		return answer_text(reply, cap, FZN_REPLY_ERROR, "the grant is not one hop");
	detail[0] = 'h';
	put_hex(detail + 1, chain[0], FZN_HOP_LEN);
	return answer(reply, cap, FZN_REPLY_OK, detail, sizeof(detail));
}

static size_t settings_refusal(char *reply, size_t cap, fzn_node_settings_err_t err);

/* `set quorum K`: the estate's k, as this node's acting root. sec 418, and
 * as the estate's setting since sec 542. */
static size_t set_quorum(fzn_node_admin_t *admin, const uint8_t *text, size_t text_len,
                         char *reply, size_t cap)
{
	char detail[8];
	unsigned long k = 0;
	size_t i;
	fzn_node_roots_err_t err;
	int n;

	if (text_len == 0u || text_len > 3u)
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "k is 1 to 255");
	for (i = 0; i < text_len; i++) {
		if (text[i] < '0' || text[i] > '9')
			return answer_text(reply, cap, FZN_REPLY_MALFORMED, "k is 1 to 255");
		k = (k * 10u) + (unsigned long)(text[i] - '0');
	}
	if (k < 1u || k > 255u)
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "k is 1 to 255");
	/* AS THE ESTATE'S SETTING, sec 542, where this node keeps settings: a
	 * root's to set, so a node that stands as less is refused before it
	 * writes anything. */
	if (admin->settings && admin->settings->estate && admin->settings->apply) {
		fzn_setting_rank_t rank;
		fzn_node_settings_err_t serr;

		if (fzn_node_apply_rank(admin->settings->apply, admin->id->pubkey, FZN_SCOPE_ESTATE,
		                        admin->settings->estate, &rank)
		            != 1
		    || rank != FZN_SETTING_RANK_ROOT)
			return answer_text(reply, cap, FZN_REPLY_ERROR, "the estate's k is a root's to set");
		serr = fzn_node_settings_write(admin->settings, FZN_SCOPE_ESTATE,
		                               admin->settings->estate,
		                               (const uint8_t *)FZN_NODE_SETTINGS_K_KEY,
		                               sizeof(FZN_NODE_SETTINGS_K_KEY) - 1u, 1, text, text_len);
		if (serr != FZN_NODE_SETTINGS_OK)
			return settings_refusal(reply, cap, serr);
	} else {
		err = fzn_node_roots_set_quorum(admin->roots, admin->store, admin->id->pubkey,
		                                admin->id->sign, (uint8_t)k);
		if (err != FZN_NODE_ROOTS_OK)
			return answer_text(reply, cap, FZN_REPLY_ERROR, fzn_node_roots_err_str(err));
	}
	/* IN FORCE AT ONCE, as resolved: a concurrent higher k still wins among
	 * the older records, and a root's setting over them. */
	if (admin->revocations) {
		uint8_t now = (uint8_t)admin->revocations->quorum;

		(void)fzn_revocation_store_set_k(
		        admin->revocations,
		        fzn_node_settings_quorum(admin->settings, fzn_node_roots_quorum(admin->roots, now)));
	}
	n = snprintf(detail, sizeof(detail), "%zu",
	             admin->revocations ? admin->revocations->quorum : (size_t)k);
	return answer(reply, cap, FZN_REPLY_OK, detail, n > 0 ? (size_t)n : 0u);
}

/* `add confirm HOP`: confirm the admin grant HOP. sec 416. */
static size_t confirm_admin(fzn_node_admin_t *admin, const uint8_t *hex, size_t hex_len,
                            char *reply, size_t cap)
{
	uint8_t hop[FZN_HOP_LEN];
	fzn_chain_hop_t view;
	fzn_node_revoke_err_t err;

	if (!unhex(hex, hex_len, hop, sizeof(hop)) || fzn_hop_open(hop, sizeof(hop), &view)
	                                                       != FZN_CHAIN_OK)
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a hop");
	if (memcmp(fzn_hop_capability(view), &admin->state->config.admin_capability,
	           sizeof(fzn_cap_id_t)) != 0)
		return answer_text(reply, cap, FZN_REPLY_ERROR, "not a grant of admin");
	err = fzn_node_admin_confirm(admin->roots, admin->store, admin->id, admin->admin_chain,
	                             admin->state->config.root, hop, admin->revocations);
	if (err != FZN_NODE_REVOKE_OK)
		return answer_text(reply, cap, FZN_REPLY_ERROR, fzn_node_revoke_err_str(err));
	return answer_text(reply, cap, FZN_REPLY_OK, NULL);
}

/* ---- contacts, sec 435 -------------------------------------------------- */

/* Whether `key` is inside this node's estate as the node sees it: itself,
 * the estate's root, or a node paired to it. A member is never a contact. */
static int is_member(const fzn_node_admin_t *admin, const uint8_t key[FZN_PUBKEY_LEN])
{
	size_t i;

	if (memcmp(key, admin->id->pubkey, FZN_PUBKEY_LEN) == 0
	    || memcmp(key, admin->state->config.root, FZN_PUBKEY_LEN) == 0)
		return 1;
	/* EVERY ROOT THAT STANDS, not only the one this node joined through:
	 * an estate added by its roots is the estate's (sec 407). */
	if (admin->roots && fzn_node_roots_stands(admin->roots, key))
		return 1;
	for (i = 0; i < admin->state->peer_count; i++)
		if (memcmp(key, admin->state->peers[i].sender, FZN_PUBKEY_LEN) == 0
		    && !fzn_node_peer_contact(&admin->state->config, &admin->state->peers[i]))
			return 1;
	return 0;
}

int fzn_node_admin_is_member(const fzn_node_admin_t *admin, const uint8_t key[FZN_PUBKEY_LEN])
{
	return admin && admin->id && admin->state && key && is_member(admin, key);
}

/* The estate's k a roster is judged at: the running store's, which follows
 * the estate's setting (sec 418); 0, the roster's default, without one. */
static size_t roster_k(const fzn_node_admin_t *admin)
{
	return admin->revocations ? admin->revocations->quorum : 0u;
}

/* THIS NODE'S ACT ON THE ROSTER, written again once the roster has room
 * when a table was found full. sec 704. */
static fzn_node_roster_err_t roster_act(fzn_node_admin_t *admin, const uint8_t *key, int add)
{
	/* NEVER HELD BEFORE, sec 1231: no incarnation of it in the roster. */
	const int first = add && admin->contact_first
	                  && fzn_node_roster_standing(admin->roster, key, admin->revocations, roster_k(admin))
	                             == FZN_ROSTER_ABSENT;
	fzn_node_roster_err_t err =
	        fzn_node_roster_write(admin->roster, admin->store, admin->id, admin->authority,
	                              admin->rng, key, add, admin->revocations, roster_k(admin));

	if (err == FZN_NODE_ROSTER_FULL && admin->roster_room
	    && admin->roster_room(admin->roster_room_ctx, admin->roster))
		err = fzn_node_roster_write(admin->roster, admin->store, admin->id, admin->authority,
		                            admin->rng, key, add, admin->revocations,
		                            roster_k(admin));
	if (first && err == FZN_NODE_ROSTER_OK)
		admin->contact_first(admin->contact_first_ctx, key);
	if (!add && err == FZN_NODE_ROSTER_OK && admin->contact_gone)
		admin->contact_gone(admin->contact_gone_ctx, key);
	return err;
}

/* THE CONTACT AS THE ROSTER SAYS, sec 489: this node's act on it, and the
 * words for a refusal. */
/* THE RUNNING PEER SET FROM THE STORE, room asked for when there are more
 * peers than `peers_cap`. sec 704. */
static fzn_persist_err_t reload_peers(fzn_node_admin_t *admin, size_t *loaded)
{
	fzn_persist_err_t err = fzn_node_peers_load(admin->store, admin->peers, admin->peers_cap,
	                                            loaded);

	if (err == FZN_PERSIST_ERR_ROOM && admin->peers_room
	    && admin->peers_room(admin->peers_room_ctx, *loaded))
		err = fzn_node_peers_load(admin->store, admin->peers, admin->peers_cap, loaded);
	return err;
}

static uint64_t admin_now_ms(const fzn_node_admin_t *admin)
{
	return admin->state->clock ? admin->state->clock() * 1000u : 0u;
}

/* `add contact NAME KEY`: a key outside the estate, by a name. */
/* `ok`, or `ok clash KEY ...` where others hold the name, sec 893: the add
 * stands, and the user hears now rather than at a refused verb later. */
static size_t contact_added(fzn_node_admin_t *admin, const uint8_t key[FZN_PUBKEY_LEN],
                            const uint8_t *name, size_t name_len, char *reply, size_t cap)
{
	uint8_t others[4][FZN_PUBKEY_LEN];
	char detail[6u + 4u * (FZN_PUBKEY_LEN * 2u + 1u)];
	size_t n = 0, i, j, at = 5u;

	if (fzn_contact_named(admin->store, (const char *)name, name_len, key, others, 4u, &n)
	            != FZN_CONTACT_OK
	    || !n)
		return answer_text(reply, cap, FZN_REPLY_OK, NULL);
	memcpy(detail, "clash", 5u);
	for (i = 0; i < n && i < 4u; i++) {
		detail[at++] = ' ';
		for (j = 0; j < FZN_PUBKEY_LEN; j++) {
			fzn_hex_byte(others[i][j], detail + at);
			at += 2u;
		}
	}
	detail[at] = '\0';
	return answer_text(reply, cap, FZN_REPLY_OK, detail);
}

static size_t add_contact(fzn_node_admin_t *admin, const uint8_t *rest, size_t rest_len,
                          char *reply, size_t cap)
{
	uint8_t key[FZN_PUBKEY_LEN];
	const uint8_t *name, *hex;
	size_t name_len, hex_len;
	char plain[FZN_CONTACT_NAME_MAX];
	const char *why = NULL;
	int r;

	if (!fzn_next_word(&rest, &rest_len, &name, &name_len)
	    || !fzn_next_word(&rest, &rest_len, &hex, &hex_len) || !unhex(hex, hex_len, key, sizeof(key)))
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "add contact NAME KEY");
	/* THE NAME AS ONE ESCAPED WORD, sec 2017: `Our%20family`. */
	if (!fzn_contact_name_word(name, name_len, plain, &name_len))
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, fzn_contact_err_str(FZN_CONTACT_ERR_NAME));
	name = (const uint8_t *)plain;
	r = fzn_node_admin_contact_add(admin, key, (const char *)name, name_len, &why);
	if (r == -2)
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, why);
	if (r == -3)
		return answer_text(reply, cap, FZN_REPLY_DENIED, why);
	if (r != 0)
		return answer_text(reply, cap, FZN_REPLY_ERROR, why);
	return contact_added(admin, key, name, name_len, reply, cap);
}

int fzn_node_admin_contact_add(fzn_node_admin_t *admin, const uint8_t key[FZN_PUBKEY_LEN],
                               const char *name, size_t name_len, const char **why)
{
	fzn_contact_err_t err;

	if (why)
		*why = NULL;
	if (!admin || !key || !name)
		return -1;
	if (is_member(admin, key)) {
		if (why)
			*why = "a member of this estate, not a contact";
		return -1;
	}
	err = fzn_contact_add(admin->store, key, name, name_len, admin_now_ms(admin));
	if (err != FZN_CONTACT_OK) {
		if (why)
			*why = fzn_contact_err_str(err);
		return err == FZN_CONTACT_ERR_NAME ? -2 : -1;
	}
	/* AND THE USER'S ACT, sec 489: an add on the roster every member pulls,
	 * unless the key is already a contact there. The name is this node's
	 * and is kept whatever the roster answers. */
	if (admin->roster) {
		fzn_node_roster_err_t rerr = roster_act(admin, key, 1);

		if (rerr != FZN_NODE_ROSTER_OK) {
			if (why)
				*why = fzn_node_roster_err_str(rerr);
			return rerr == FZN_NODE_ROSTER_NO_STANDING ? -3 : -1;
		}
	}
	if (admin->contact_named)
		admin->contact_named(admin->contact_named_ctx, key, name, name_len);
	return 0;
}

/* `remove contact NAME`. What was granted to it is revoked as chains are,
 * not here; but removing SUSPENDS it at once, sec 454 -- the remote handler
 * serves nothing to a key the list no longer holds. */
static size_t remove_contact(fzn_node_admin_t *admin, const uint8_t *rest, size_t rest_len,
                             char *reply, size_t cap)
{
	const uint8_t *name;
	size_t name_len;
	fzn_contact_t c;
	fzn_contact_err_t err;

	const char *why = NULL;
	int r;

	if (!fzn_next_word(&rest, &rest_len, &name, &name_len))
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "remove contact NAME");
	err = fzn_contact_find(admin->store, (const char *)name, name_len, &c);
	if (err != FZN_CONTACT_OK)
		return answer_text(reply, cap,
		                   err == FZN_CONTACT_ERR_NAME ? FZN_REPLY_MALFORMED : FZN_REPLY_ERROR,
		                   fzn_contact_err_str(err));
	r = fzn_node_admin_contact_remove(admin, c.key, &why);
	return answer_text(reply, cap,
	                   r == 0 ? FZN_REPLY_OK : r == -3 ? FZN_REPLY_DENIED : FZN_REPLY_ERROR,
	                   r == 0 ? NULL : why);
}

int fzn_node_admin_contact_remove(fzn_node_admin_t *admin, const uint8_t key[FZN_PUBKEY_LEN],
                                  const char **why)
{
	fzn_contact_err_t err;

	if (why)
		*why = NULL;
	if (!admin || !key)
		return -1;
	/* THE ROSTER FIRST, sec 489: a removal every member pulls, which
	 * suspends the contact there as here. One already not active here --
	 * removed on another member -- needs none, and its name goes. */
	if (admin->roster) {
		fzn_node_roster_err_t rerr = roster_act(admin, key, 0);

		if (rerr != FZN_NODE_ROSTER_OK && rerr != FZN_NODE_ROSTER_ABSENT) {
			if (why)
				*why = fzn_node_roster_err_str(rerr);
			return rerr == FZN_NODE_ROSTER_NO_STANDING ? -3 : -1;
		}
	}
	err = fzn_contact_remove(admin->store, key);
	if (err != FZN_CONTACT_OK) {
		if (why)
			*why = fzn_contact_err_str(err);
		return -1;
	}
	if (admin->contact_named)
		admin->contact_named(admin->contact_named_ctx, key, NULL, 0);
	return 0;
}

/* EVERY CONTACT, read once per change of the store (sec 704's stamp), into
 * *ALL and *COUNT: 1, or 0 when they did not read. */
static int contacts_all(fzn_node_admin_t *admin, fzn_contact_t **all_out, size_t *count_out)
{
	static fzn_contact_t own[FZN_CONTACTS_MAX];
	fzn_contact_t *all = admin->contacts ? admin->contacts : own;
	size_t room = admin->contacts ? admin->contacts_cap : FZN_CONTACTS_MAX;
	size_t count = 0;
	fzn_contact_err_t cerr;
	uint64_t stamp;

	stamp = admin->contacts_stamp ? admin->contacts_stamp(admin->contacts_room_ctx) : 0u;
	if (admin->contacts_stamp && admin->contacts_stamp_held && stamp == admin->contacts_stamped) {
		count = admin->contacts_stamped_n;
	} else {
		admin->contacts_stamp_held = 0;
		cerr = fzn_contact_list(admin->store, all, room, &count);
		/* MORE THAN THE ROOM, sec 704: room asked for, and listed again. */
		if (cerr == FZN_CONTACT_ERR_ROOM && admin->contacts_room
		    && admin->contacts_room(admin->contacts_room_ctx, count)) {
			all = admin->contacts;
			cerr = fzn_contact_list(admin->store, all, admin->contacts_cap, &count);
		}
		if (cerr != FZN_CONTACT_OK)
			return 0;
		admin->contacts_stamped = stamp;
		admin->contacts_stamped_n = count;
		admin->contacts_stamp_held = 1;
	}
	*all_out = all;
	*count_out = count;
	return 1;
}

/* WHERE A CONTACT STANDS on the roster (sec 489), FZN_NODE_CONTACT_*. */
static unsigned contact_standing(fzn_node_admin_t *admin, const uint8_t key[FZN_PUBKEY_LEN])
{
	fzn_roster_state_t st;

	if (!admin->roster)
		return FZN_NODE_CONTACT_ACTIVE;
	st = fzn_node_roster_standing(admin->roster, key, admin->revocations, roster_k(admin));
	return st == FZN_ROSTER_SUSPENDED ? FZN_NODE_CONTACT_SUSPENDED
	       : st == FZN_ROSTER_RETIRED ? FZN_NODE_CONTACT_RETIRED
	       : st == FZN_ROSTER_ABSENT  ? FZN_NODE_CONTACT_ABSENT
	                                  : FZN_NODE_CONTACT_ACTIVE;
}

int fzn_node_admin_contacts_each(fzn_node_admin_t *admin,
                                 void (*each)(void *ctx, const uint8_t key[FZN_PUBKEY_LEN],
                                              const char *name, size_t name_len, unsigned standing),
                                 void *ctx)
{
	fzn_contact_t *all;
	size_t count, i;

	if (!contacts_all(admin, &all, &count))
		return 0;
	for (i = 0; i < count; i++)
		each(ctx, all[i].key, all[i].name, all[i].name_len, contact_standing(admin, all[i].key));
	return 1;
}

/* `list contact [FROM]`: `ok TOTAL FROM NAME,KEY ...`, a page at a time. */
static size_t list_contacts(fzn_node_admin_t *admin, const uint8_t *rest, size_t rest_len,
                            char *reply, size_t cap)
{
	static const char *const WORD[] = { "", ",suspended", ",retired", ",absent" };
	static char detail[FZN_REPLY_MAX];
	fzn_contact_t *all;
	size_t limit = fzn_reply_ok_room(cap);
	size_t count = 0, from = 0, used, i, k;
	const uint8_t *w;
	size_t w_len;
	int n;

	if (fzn_next_word(&rest, &rest_len, &w, &w_len))
		for (i = 0; i < w_len; i++) {
			if (w[i] < '0' || w[i] > '9' || from > ((size_t)1 << 30))
				return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not an index");
			from = (from * 10u) + (size_t)(w[i] - '0');
		}
	if (!contacts_all(admin, &all, &count))
		return answer_text(reply, cap, FZN_REPLY_ERROR, "the contacts did not read");
	if (from > count)
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "past the last contact");
	n = snprintf(detail, sizeof(detail), "%zu %zu", count, from);
	if (n < 0 || (size_t)n >= limit)
		return 0;
	used = (size_t)n;
	for (i = from; i < count; i++) {
		/* ITS NAME AS ONE WORD, escaped, sec 2017: a space or a comma in it
		 * would read as the next row or field. */
		char esc[FZN_CONTACT_NAME_WORD_MAX + 1u];
		size_t esc_len = fzn_contact_name_escape(all[i].name, all[i].name_len, esc, sizeof(esc));
		size_t need = 1u + esc_len + 1u + (FZN_PUBKEY_LEN * 2u);

		if (!esc_len)
			continue;
		if (limit - used < need)
			break;
		detail[used++] = ' ';
		memcpy(detail + used, esc, esc_len);
		used += esc_len;
		detail[used++] = ',';
		for (k = 0; k < FZN_PUBKEY_LEN; k++)
			used += (size_t)snprintf(detail + used, 3u, "%02x", all[i].key[k]);
		/* NOT A CONTACT ON THE ROSTER, sec 489: removed on another
		 * member, retired, or held by a writer since revoked -- named
		 * here and served nothing. */
		if (admin->roster) {
			const char *word = WORD[contact_standing(admin, all[i].key)];
			size_t wl = strlen(word);

			if (limit - used < wl) {
				used -= need;
				break;
			}
			memcpy(detail + used, word, wl);
			used += wl;
		}
	}
	return answer(reply, cap, FZN_REPLY_OK, detail, used);
}

/* ---- groups, sec 626 ------------------------------------------------------ */

int fzn_node_admin_group_forget(void *ctx, const uint8_t *id)
{
	fzn_node_admin_t *admin = ctx;
	fzn_notes_store_t notes;
	size_t gone = 0;

	if (!admin || !id || !admin->state || !admin->state->hash)
		return 0;
	return fzn_notes_store_init(&notes, admin->store, admin->state->hash) == FZN_NOTES_OK
	       && fzn_notes_share_forget(&notes, id, &gone) == FZN_NOTES_OK
	       && (!admin->files_forget || admin->files_forget(admin->files_ctx, id));
}

/* ---- retention rules, sec 475 ------------------------------------------- */

/* `add retention RULE` and `remove retention RULE`: a rule of
 * `log/retain.h`'s, kept in the store and applied by the writer from its
 * next pass. Either spelling of a rule removes it. */
/* ---- retention rules as settings, sec 541 ------------------------------ */

/* A rule's key and its canonical text, which is its value. */
#define RETENTION_KEY_LEN FZN_NODE_SETTINGS_RULE_KEY_LEN

static int retention_cell(const fzn_node_admin_t *admin, const fzn_retain_rule_t *rule,
                          uint8_t key[RETENTION_KEY_LEN], char text[FZN_RETAIN_TEXT_MAX],
                          size_t *text_len)
{
	return fzn_retain_text(rule, text, FZN_RETAIN_TEXT_MAX, text_len) == FZN_RETAIN_OK
	       && *text_len <= FZN_SETTING_VALUE_MAX
	       && fzn_node_settings_rule_key(admin->state->hash, text, *text_len, key);
}

static size_t settings_refusal(char *reply, size_t cap, fzn_node_settings_err_t err)
{
	if (err == FZN_NODE_SETTINGS_REFUSED)
		return answer_text(reply, cap, FZN_REPLY_ERROR,
		                   "this node stands as neither a root nor an admin");
	return answer_text(reply, cap,
	                   err == FZN_NODE_SETTINGS_MALFORMED ? FZN_REPLY_MALFORMED : FZN_REPLY_ERROR,
	                   fzn_node_settings_err_str(err));
}

/* SET OR CLEAR one rule as a setting of `scope` about `about`. A clear that
 * leaves the rule in force -- a higher rank holds it -- says so. `*held`
 * says whether a removal found the rule among the settings at all. */
static size_t rule_as_setting(fzn_node_admin_t *admin, fzn_scope_t scope, const uint8_t *about,
                              const fzn_retain_rule_t *rule, int add, int *held, char *reply,
                              size_t cap)
{
	uint8_t key[RETENTION_KEY_LEN], value[FZN_SETTING_VALUE_MAX];
	char text[FZN_RETAIN_TEXT_MAX];
	size_t text_len = 0, value_len = 0;
	fzn_setting_rank_t rank;
	fzn_node_settings_err_t err;

	*held = 1;
	if (!retention_cell(admin, rule, key, text, &text_len))
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "the rule does not fit a setting");
	if (!add && !fzn_node_settings_get(admin->settings, scope, about, key, sizeof(key), value,
	                                   &value_len, &rank)) {
		*held = 0;
		return 0;
	}
	err = fzn_node_settings_write(admin->settings, scope, about, key, sizeof(key), add,
	                              (const uint8_t *)text, add ? text_len : 0u);
	if (err != FZN_NODE_SETTINGS_OK)
		return settings_refusal(reply, cap, err);
	if (!add && fzn_node_settings_get(admin->settings, scope, about, key, sizeof(key), value,
	                                  &value_len, &rank))
		return answer_text(reply, cap, FZN_REPLY_ERROR,
		                   "a higher rank keeps the rule, which this node's clear does not reach");
	return answer_text(reply, cap, FZN_REPLY_OK, NULL);
}

/* THE RULES KEPT AS SETTINGS of `scope` about `about`, added to `rules`
 * where their canonical text is not there already. */
struct rule_list {
	fzn_retain_rule_t *rules;
	size_t cap, n, unread;
	fzn_scope_t scope;
	const uint8_t *about;
};

static int rule_listed(const struct rule_list *l, const fzn_retain_rule_t *rule)
{
	char a[FZN_RETAIN_TEXT_MAX], b[FZN_RETAIN_TEXT_MAX];
	size_t a_len = 0, b_len = 0, i;

	if (fzn_retain_text(rule, a, sizeof(a), &a_len) != FZN_RETAIN_OK)
		return 0;
	for (i = 0; i < l->n; i++)
		if (fzn_retain_text(&l->rules[i], b, sizeof(b), &b_len) == FZN_RETAIN_OK
		    && a_len == b_len && memcmp(a, b, a_len) == 0)
			return 1;
	return 0;
}

static void collect_rule(void *ctx, const fzn_setting_t *s, fzn_setting_rank_t rank)
{
	struct rule_list *l = (struct rule_list *)ctx;
	fzn_retain_rule_t rule;

	(void)rank;
	if (s->scope != l->scope || memcmp(s->about, l->about, FZN_SUBJECT_LEN) != 0
	    || s->key_len < 11u || memcmp(s->key, "retention/", 10u) != 0)
		return;
	if (fzn_retain_parse((const char *)s->value, s->value_len, &rule) != FZN_RETAIN_OK) {
		l->unread++;
		return;
	}
	if (rule_listed(l, &rule))
		return;
	if (l->n >= l->cap) {
		l->unread++;
		return;
	}
	l->rules[l->n++] = rule;
}

/* `force RULE`, sec 2069: the person's word that a rule weighed too heavy
 * is meant. The word is taken off `*rest`; 1 where it was there. A rule's
 * first word is its kind, so no rule begins `force`. */
static int forced(const uint8_t **rest, size_t *rest_len)
{
	if (*rest_len < 6u || memcmp(*rest, "force ", 6u) != 0)
		return 0;
	*rest += 6;
	*rest_len -= 6u;
	return 1;
}

static size_t change_retention(fzn_node_admin_t *admin, int add, const uint8_t *rest,
                               size_t rest_len, char *reply, size_t cap)
{
	fzn_retain_rule_t rule;
	fzn_log_rules_err_t err;
	const int force = add && forced(&rest, &rest_len);

	if (!rest_len || fzn_retain_parse((const char *)rest, rest_len, &rule) != FZN_RETAIN_OK)
		return answer_text(reply, cap, FZN_REPLY_MALFORMED,
		                   "prune|keep PROGRAM|* [level=LETTERS] [subsystem=PATH] "
		                   "age|size|count N, or prune|keep messages [contact=KEY] "
		                   "age|size|count N");
	/* TOO HEAVY, unless forced: refused with what it would weigh. */
	if (add && !force && admin->weigh) {
		const size_t n = admin->weigh(admin->weigh_ctx, 0, &rule, reply, cap);

		if (n)
			return n;
	}
	/* AS THIS HOST'S SETTING, sec 541, where this node keeps settings: an
	 * admin's node then holds it too, and may set it. A removal also takes
	 * the rule out of the store's older rows, where it may still be. */
	if (admin->settings) {
		int held = 1, legacy;
		size_t n = rule_as_setting(admin, FZN_SCOPE_HOST, admin->id->pubkey, &rule, add, &held,
		                           reply, cap);

		if (add)
			return n;
		legacy = fzn_log_rules_remove(admin->store, admin->state->hash, &rule)
		         == FZN_LOG_RULES_OK;
		if (held)
			return n;
		return legacy ? answer_text(reply, cap, FZN_REPLY_OK, NULL)
		              : answer_text(reply, cap, FZN_REPLY_ERROR,
		                            fzn_log_rules_err_str(FZN_LOG_RULES_ERR_ABSENT));
	}
	err = add ? fzn_log_rules_add(admin->store, admin->state->hash, &rule,
	                              admin->state->clock ? admin->state->clock() * 1000u : 0u)
	          : fzn_log_rules_remove(admin->store, admin->state->hash, &rule);
	if (err == FZN_LOG_RULES_OK)
		return answer_text(reply, cap, FZN_REPLY_OK, NULL);
	return answer_text(reply, cap,
	                   err == FZN_LOG_RULES_ERR_MALFORMED ? FZN_REPLY_MALFORMED : FZN_REPLY_ERROR,
	                   fzn_log_rules_err_str(err));
}

/* A RULE CHANGED, answered in `reply`'s `n` bytes: one taken out is told of, sec 2289. */
static size_t rule_changed(fzn_node_admin_t *admin, int add, const uint8_t *rest, size_t rest_len, const char *reply, size_t n)
{
	fzn_retain_rule_t rule;

	if (!add && admin->rule_gone && n >= 2u && memcmp(reply, "ok", 2u) == 0
	    && fzn_retain_parse((const char *)rest, rest_len, &rule) == FZN_RETAIN_OK)
		admin->rule_gone(admin->rule_gone_ctx, &rule);
	return n;
}

/* `ok COUNT RULE ...`, each rule in its canonical text with a byte below
 * 0x21, `%` and `,` as `%XX`, so a rule is one word. */
static size_t rules_reply(const fzn_retain_rule_t *rules, size_t count, char *reply, size_t cap)
{
	static char detail[FZN_REPLY_MAX];
	size_t limit = fzn_reply_ok_room(cap);
	size_t used, i, j;
	int n;

	n = snprintf(detail, sizeof(detail), "%zu", count);
	if (n < 0 || (size_t)n >= limit)
		return 0;
	used = (size_t)n;
	for (i = 0; i < count; i++) {
		char text[FZN_RETAIN_TEXT_MAX], word[(FZN_RETAIN_TEXT_MAX * 3u) + 2u];
		size_t len = 0, w = 0;

		if (fzn_retain_text(&rules[i], text, sizeof(text), &len) != FZN_RETAIN_OK)
			return answer_text(reply, cap, FZN_REPLY_ERROR, "a held rule will not read");
		word[w++] = ' ';
		for (j = 0; j < len; j++) {
			unsigned char c = (unsigned char)text[j];

			if (c < 0x21u || c == '%' || c == ',' || c == 0x7fu) {
				(void)snprintf(word + w, 4u, "%%%02X", c);
				w += 3u;
			} else {
				word[w++] = (char)c;
			}
		}
		if (limit - used < w)
			return answer_text(reply, cap, FZN_REPLY_ERROR, "the rules do not fit a line");
		memcpy(detail + used, word, w);
		used += w;
	}
	return answer(reply, cap, FZN_REPLY_OK, detail, used);
}

/* `list retention`: this node's own rules -- the store's older rows, and
 * since sec 541 this host's settings. */
static size_t list_retention(fzn_node_admin_t *admin, char *reply, size_t cap)
{
	static fzn_retain_rule_t rules[FZN_RETAIN_RULES_MAX];
	size_t count = 0;
	fzn_log_rules_err_t err = fzn_log_rules_list(admin->store, rules, FZN_LOG_RULES_MAX, &count);
	struct rule_list l;

	if (err != FZN_LOG_RULES_OK)
		return answer_text(reply, cap, FZN_REPLY_ERROR, fzn_log_rules_err_str(err));
	l.rules = rules;
	l.cap = FZN_RETAIN_RULES_MAX;
	l.n = count;
	l.unread = 0;
	l.scope = FZN_SCOPE_HOST;
	l.about = admin->id->pubkey;
	if (admin->settings
	    && (fzn_node_settings_each(admin->settings, collect_rule, &l) != FZN_NODE_SETTINGS_OK
	        || l.unread))
		return answer_text(reply, cap, FZN_REPLY_ERROR,
		                   "a rule kept as a setting does not read, or past what one list holds");
	return rules_reply(rules, l.n, reply, cap);
}

/* `add estate-retention RULE` and `remove estate-retention RULE`: one of the
 * estate's rules, as this node's acting root, carried with the root
 * records to every host (sec 476) -- or, with no root here, as the admin
 * this node's admin chain makes it (sec 479). */
static size_t change_estate_retention(fzn_node_admin_t *admin, int add, const uint8_t *rest,
                                      size_t rest_len, char *reply, size_t cap)
{
	fzn_retain_rule_t rule;
	fzn_node_roots_err_t err;
	const int force = add && forced(&rest, &rest_len);

	if (!rest_len || fzn_retain_parse((const char *)rest, rest_len, &rule) != FZN_RETAIN_OK)
		return answer_text(reply, cap, FZN_REPLY_MALFORMED,
		                   "prune|keep PROGRAM|* [level=LETTERS] [subsystem=PATH] "
		                   "age|size|count N, or prune|keep messages [contact=KEY] "
		                   "age|size|count N");
	if (add && !force && admin->weigh) {
		const size_t n = admin->weigh(admin->weigh_ctx, 1, &rule, reply, cap);

		if (n)
			return n;
	}
	/* AS THE ESTATE'S SETTING, sec 541, where this node keeps settings: its
	 * rank, a root's or an admin's, is judged as any setting's is. A rule
	 * only the older records hold is removed the older way, below. */
	if (admin->settings && admin->settings->estate) {
		int held = 1;
		size_t n = rule_as_setting(admin, FZN_SCOPE_ESTATE, admin->settings->estate, &rule, add,
		                           &held, reply, cap);

		if (add || held)
			return n;
	}
	err = fzn_node_roots_set_retention(admin->roots, admin->store, admin->id->pubkey,
	                                   admin->id->sign, &rule, add);
	/* NO ROOT HERE, AN ADMIN PERHAPS, sec 479: the holder's "admin (and
	 * root) capability". The record is this node's act, in its journal,
	 * and a reader rebuilds the admin chain from the grants (sec 505). */
	if (err == FZN_NODE_ROOTS_NOT_ROOT && admin->admin_chain && admin->admin_chain->hop_count)
		err = fzn_node_roots_set_retention_as_admin(
		        admin->roots, admin->store, admin->id->pubkey, admin->id->sign,
		        (const uint8_t (*)[FZN_HOP_LEN])admin->admin_chain->hops,
		        admin->admin_chain->hop_count, admin->state->config.root, &rule, add);
	if (err == FZN_NODE_ROOTS_OK)
		return answer_text(reply, cap, FZN_REPLY_OK, NULL);
	if (err == FZN_NODE_ROOTS_NOT_ROOT)
		return answer_text(reply, cap, FZN_REPLY_ERROR,
		                   "this node stands as neither a root nor an admin");
	return answer_text(reply, cap,
	                   err == FZN_NODE_ROOTS_MALFORMED ? FZN_REPLY_MALFORMED : FZN_REPLY_ERROR,
	                   err == FZN_NODE_ROOTS_HELD       ? "the rule is the estate's already"
	                   : err == FZN_NODE_ROOTS_REFUSED && !add ? "no such estate rule"
	                                                       : fzn_node_roots_err_str(err));
}

/* `list estate-retention`: the estate's rules as this node resolves them.
 * Non-mutating: the rules are the estate's, and travel with its root
 * records. A record whose text is no rule here is refused aloud rather
 * than listed short. */
static size_t list_estate_retention(fzn_node_admin_t *admin, char *reply, size_t cap)
{
	static fzn_retain_rule_t rules[FZN_NODE_ROOT_RETENTION_MAX];
	size_t count = 0, unread = 0;

	if (fzn_node_roots_retention(admin->roots, rules, FZN_NODE_ROOT_RETENTION_MAX, &count,
	                             &unread)
	    != FZN_NODE_ROOTS_OK)
		return answer_text(reply, cap, FZN_REPLY_ERROR, "the estate's rules did not resolve");
	if (unread)
		return answer_text(reply, cap, FZN_REPLY_ERROR,
		                   "an estate rule is not one this node reads");
	/* AND THE ESTATE'S SETTINGS, sec 541. */
	if (admin->settings && admin->settings->estate) {
		struct rule_list l;

		l.rules = rules;
		l.cap = FZN_NODE_ROOT_RETENTION_MAX;
		l.n = count;
		l.unread = 0;
		l.scope = FZN_SCOPE_ESTATE;
		l.about = admin->settings->estate;
		if (fzn_node_settings_each(admin->settings, collect_rule, &l) != FZN_NODE_SETTINGS_OK
		    || l.unread)
			return answer_text(reply, cap, FZN_REPLY_ERROR,
			                   "an estate rule kept as a setting does not read");
		count = l.n;
	}
	return rules_reply(rules, count, reply, cap);
}

/* `grant share NAME PREKEY`: pair the contact NAME's node, whose prekey
 * record this is, for the share capability, and answer the card it accepts.
 * sec 436. Granted by this node's own key whatever the estate's root is: a
 * share is this node's grant of its own notes. What it reaches is the share
 * table's (`add share`), so one grant serves every subtree shared with the
 * contact, and granting again replaces the pairing. */
static size_t grant_share(fzn_node_admin_t *admin, const uint8_t *rest, size_t rest_len,
                          char *reply, size_t cap)
{
	uint8_t record_bytes[FZN_PREKEY_LEN_TOTAL];
	uint8_t card[FZN_PROVISION_MAX_LEN];
	char text[FZN_PROVISION_TEXT_MAX_LEN];
	fzn_prekey_record_t record;
	fzn_contact_t contact;
	fzn_contact_err_t cerr;
	fzn_node_pair_err_t perr;
	const uint8_t *name, *hex;
	size_t name_len, hex_len, card_len = 0, loaded = 0;
	uint64_t now;

	if (!admin->state->config.has_share)
		return answer_text(reply, cap, FZN_REPLY_ERROR, "this node does not share notes");
	if (!fzn_next_word(&rest, &rest_len, &name, &name_len)
	    || !fzn_next_word(&rest, &rest_len, &hex, &hex_len))
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "grant share NAME PREKEY");
	if (!unhex(hex, hex_len, record_bytes, sizeof(record_bytes))
	    || fzn_prekey_open(record_bytes, sizeof(record_bytes), &record) != FZN_PREKEY_OK)
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a prekey record");
	cerr = fzn_contact_find(admin->store, (const char *)name, name_len, &contact);
	if (cerr != FZN_CONTACT_OK)
		return answer_text(reply, cap,
		                   cerr == FZN_CONTACT_ERR_NAME ? FZN_REPLY_MALFORMED : FZN_REPLY_ERROR,
		                   fzn_contact_err_str(cerr));
	/* THE CONTACT'S OWN NODE: the record must be signed by the key the
	 * contact was added under, or the grant goes to whoever handed over a
	 * prekey. */
	if (memcmp(record.host, contact.key, FZN_PUBKEY_LEN) != 0)
		return answer_text(reply, cap, FZN_REPLY_ERROR, "that prekey is not the contact's");
	/* A member is paired as one; a share chain would replace its grant. */
	if (is_member(admin, contact.key))
		return answer_text(reply, cap, FZN_REPLY_ERROR,
		                   "a member of this estate, not a contact");
	now = admin->state->clock ? admin->state->clock() : 0u;
	perr = fzn_node_pair(admin->id, admin->id->pubkey, &admin->state->config.share_capability,
	                     NULL, 0, admin->store, record, now, now + admin->card_lifetime, card,
	                     sizeof(card), &card_len);
	if (perr != FZN_NODE_PAIR_OK)
		return answer_text(reply, cap, FZN_REPLY_ERROR, fzn_node_pair_err_str(perr));
	if (reload_peers(admin, &loaded)
	    != FZN_PERSIST_OK)
		return answer_text(reply, cap, FZN_REPLY_ERROR,
		                   "granted and saved, and the running peer set did not reload");
	admin->state->peers = admin->peers;
	admin->state->peer_count = loaded;
	if (fzn_provision_text(card, card_len, text, sizeof(text)) != FZN_PROVISION_OK)
		return answer_text(reply, cap, FZN_REPLY_ERROR,
		                   "granted and saved, and the card would not encode");
	return answer(reply, cap, FZN_REPLY_OK, text, strlen(text));
}

/* `add received NAME HOST PORT PATH`: take the card the contact NAME's node
 * answered `grant share` with, as the pairing this node asks it under, and
 * pull from HOST PORT. sec 437. PATH is a file holding the card's text, read
 * by the node as itself: a one-hop card is some 650 characters, past what
 * one request line carries (FZN_REQUEST_MAX), where a reply has room. THE CARD IS CHECKED BEFORE IT IS TAKEN: it
 * must be one hop, granted by the contact's own key, for this node's share
 * capability -- a member's card handed over as a share would otherwise be
 * filed as one, and a share card from somebody else under this contact's
 * name. */
static size_t accept_share(fzn_node_admin_t *admin, const uint8_t *rest, size_t rest_len,
                           char *reply, size_t cap)
{
	static uint8_t card[FZN_PROVISION_MAX_LEN];
	static char text[FZN_PROVISION_TEXT_MAX_LEN + 2u];
	const uint8_t *name, *host, *port_w, *path;
	size_t name_len, host_len, port_len, path_len, text_len = 0, card_len = 0, i;
	char file[512];
	FILE *f;
	unsigned long port = 0;
	fzn_provision_card_t opened;
	fzn_chain_hop_t hop;
	fzn_node_pairing_t pairing;
	fzn_contact_t contact;
	fzn_contact_err_t cerr;
	fzn_node_pair_err_t perr;
	fzn_node_received_err_t rerr;

	if (!admin->state->config.has_share)
		return answer_text(reply, cap, FZN_REPLY_ERROR, "this node keeps no notes to share");
	if (!fzn_next_word(&rest, &rest_len, &name, &name_len)
	    || !fzn_next_word(&rest, &rest_len, &host, &host_len)
	    || !fzn_next_word(&rest, &rest_len, &port_w, &port_len)
	    || !fzn_next_word(&rest, &rest_len, &path, &path_len) || port_len > 5u
	    || path_len >= sizeof(file) || memchr(path, '\0', path_len)
	    || !fzn_node_received_host_ok((const char *)host, host_len))
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "add received NAME HOST PORT PATH");
	for (i = 0; i < port_len; i++) {
		if (port_w[i] < '0' || port_w[i] > '9')
			return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a port");
		port = (port * 10u) + (unsigned long)(port_w[i] - '0');
	}
	if (port == 0u || port > 65535u)
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a port");
	cerr = fzn_contact_find(admin->store, (const char *)name, name_len, &contact);
	if (cerr != FZN_CONTACT_OK)
		return answer_text(reply, cap,
		                   cerr == FZN_CONTACT_ERR_NAME ? FZN_REPLY_MALFORMED : FZN_REPLY_ERROR,
		                   fzn_contact_err_str(cerr));
	memcpy(file, path, path_len);
	file[path_len] = '\0';
	/* AN ABSOLUTE PATH ONLY, sec 662: a relative one is read where the
	 * daemon was started, which no client sees. */
	if (file[0] != '/')
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "the card's path is absolute");
	f = fopen(file, "rb");
	if (!f)
		return answer_text(reply, cap, FZN_REPLY_ERROR, "cannot read that file");
	text_len = fread(text, 1u, sizeof(text) - 1u, f);
	(void)fclose(f);
	/* THE TEXT AS `grant share` ANSWERED IT, with whatever line ending the
	 * file was saved with taken off. */
	while (text_len && (text[text_len - 1u] == '\n' || text[text_len - 1u] == '\r'
	                    || text[text_len - 1u] == ' '))
		text_len--;
	text[text_len] = '\0';
	if (fzn_provision_from_text(text, card, sizeof(card), &card_len) != FZN_PROVISION_OK
	    || fzn_provision_open(card, card_len, &opened) != FZN_PROVISION_OK
	    || fzn_hop_open(opened.hop, FZN_HOP_LEN, &hop) != FZN_CHAIN_OK)
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "not a card");
	if (opened.hop_count != 1u || memcmp(opened.root, contact.key, FZN_PUBKEY_LEN) != 0
	    || memcmp(fzn_hop_grantor(hop), contact.key, FZN_PUBKEY_LEN) != 0)
		return answer_text(reply, cap, FZN_REPLY_ERROR, "that card is not the contact's grant");
	if (memcmp(fzn_hop_capability(hop)->b, admin->state->config.share_capability.b,
	           FZN_CAP_ID_LEN)
	    != 0)
		return answer_text(reply, cap, FZN_REPLY_ERROR, "that card grants no share");
	perr = fzn_node_pairing_accept(admin->id, card, card_len,
	                               admin->state->clock ? admin->state->clock() : 0u, admin->store,
	                               &pairing);
	fzn_wipe(&pairing, sizeof(pairing));
	if (perr != FZN_NODE_PAIR_OK)
		return answer_text(reply, cap, FZN_REPLY_ERROR, fzn_node_pair_err_str(perr));
	rerr = fzn_node_received_add(admin->store, contact.key, (const char *)host, host_len,
	                             (uint16_t)port, admin_now_ms(admin));
	if (rerr != FZN_NODE_RECEIVED_OK)
		return answer_text(reply, cap, FZN_REPLY_ERROR, fzn_node_received_err_str(rerr));
	admin->received_fresh = 1;
	return answer_text(reply, cap, FZN_REPLY_OK, NULL);
}

/* `list received`: `ok COUNT NAME,HOST,PORT ...`, a share accepted from a
 * contact since forgotten naming its key. */
static size_t list_received(fzn_node_admin_t *admin, char *reply, size_t cap)
{
	static fzn_node_received_t *all;
	static size_t room;
	static char detail[FZN_REPLY_MAX];
	size_t limit = fzn_reply_ok_room(cap);
	size_t count = 0, used, i, k;
	int n;

	if (fzn_node_received_all(admin->store, &all, &room, &count) != FZN_NODE_RECEIVED_OK)
		return answer_text(reply, cap, FZN_REPLY_ERROR, "the accepted shares did not read");
	n = snprintf(detail, sizeof(detail), "%zu", count);
	if (n < 0 || (size_t)n >= limit)
		return 0;
	used = (size_t)n;
	for (i = 0; i < count; i++) {
		fzn_contact_t contact;
		char who[FZN_CONTACT_NAME_WORD_MAX + (FZN_PUBKEY_LEN * 2u) + 1u];
		char port[8];
		size_t who_len, port_len;

		/* THE NAME ONE ESCAPED WORD, sec 2037: raw, "Our Bob" ended the row. */
		who_len = fzn_contact_get(admin->store, all[i].sharer, &contact) == FZN_CONTACT_OK
		                  ? fzn_contact_name_escape(contact.name, contact.name_len, who, sizeof(who))
		                  : 0u;
		if (!who_len) {
			for (k = 0; k < FZN_PUBKEY_LEN; k++)
				(void)snprintf(who + (2u * k), 3u, "%02x", all[i].sharer[k]);
			who_len = FZN_PUBKEY_LEN * 2u;
		}
		n = snprintf(port, sizeof(port), "%u", (unsigned)all[i].port);
		port_len = n > 0 ? (size_t)n : 0u;
		if (limit - used < 1u + who_len + 1u + all[i].host_len + 1u + port_len)
			break;
		detail[used++] = ' ';
		memcpy(detail + used, who, who_len);
		used += who_len;
		detail[used++] = ',';
		memcpy(detail + used, all[i].host, all[i].host_len);
		used += all[i].host_len;
		detail[used++] = ',';
		memcpy(detail + used, port, port_len);
		used += port_len;
	}
	return answer(reply, cap, FZN_REPLY_OK, detail, used);
}

/* `remove received NAME`: stop pulling what the contact NAME shares, and
 * forget what was pulled. sec 437. */
static size_t remove_received(fzn_node_admin_t *admin, const uint8_t *rest, size_t rest_len,
                              char *reply, size_t cap)
{
	const uint8_t *name;
	size_t name_len, gone = 0;
	fzn_contact_t contact;
	fzn_contact_err_t cerr;
	fzn_node_received_err_t rerr;

	if (!fzn_next_word(&rest, &rest_len, &name, &name_len))
		return answer_text(reply, cap, FZN_REPLY_MALFORMED, "remove received NAME");
	cerr = fzn_contact_find(admin->store, (const char *)name, name_len, &contact);
	if (cerr != FZN_CONTACT_OK)
		return answer_text(reply, cap,
		                   cerr == FZN_CONTACT_ERR_NAME ? FZN_REPLY_MALFORMED : FZN_REPLY_ERROR,
		                   fzn_contact_err_str(cerr));
	rerr = fzn_node_received_remove(admin->store, contact.key);
	if (rerr != FZN_NODE_RECEIVED_OK)
		return answer_text(reply, cap, FZN_REPLY_ERROR, fzn_node_received_err_str(rerr));
	admin->received_fresh = 1;
	/* WHAT WAS PULLED GOES TOO: a share this node stopped taking is not
	 * one it keeps reading from a copy nobody refreshes. */
	if (fzn_notes_received_forget(admin->store, admin->state->hash, contact.key, &gone)
	    != FZN_NOTES_OK)
		return answer_text(reply, cap, FZN_REPLY_ERROR,
		                   "stopped, and the pulled notes would not all go");
	return answer_text(reply, cap, FZN_REPLY_OK, NULL);
}

size_t fzn_node_admin_handle(void *ctx, fzn_authz_verdict_t verdict, fzn_origin_t origin,
                             const fzn_peer_t *peer, const fzn_request_t *request,
                             char *reply, size_t reply_cap)
{
	fzn_node_admin_t *admin = (fzn_node_admin_t *)ctx;
	const uint8_t *rest;
	size_t rest_len, from = 0;

	(void)verdict; /* not called on a denial -- node/local.h */
	(void)peer;
	if (!admin || !admin->state || !admin->id || !admin->store || !admin->peers || !request
	    || !reply)
		return 0;

	if (request->parsed == FZN_VERB_STATUS)
		return 0;

	if (fzn_verb_mutates(request->parsed) && origin != FZN_ORIGIN_SAME_USER)
		return answer_text(reply, reply_cap, FZN_REPLY_DENIED,
		                   "changing this node needs its own user");

	/* THIS NODE'S PREKEY RECORD, as `fuzznetd --prekey` prints it: what a
	 * root pairs this device by when it joins the estate (sec 638). */
	if (request->parsed == FZN_VERB_GET && request->arg && request->arg_len == 6u
	    && memcmp(request->arg, "prekey", 6u) == 0) {
		char text[FZN_PREKEY_LEN_TOTAL * 2u];
		size_t i;

		if (origin != FZN_ORIGIN_SAME_USER)
			return answer_text(reply, reply_cap, FZN_REPLY_DENIED,
			                   "this node's prekey is its own user's to read");
		for (i = 0; i < FZN_PREKEY_LEN_TOTAL; i++) {
			fzn_hex_byte(admin->id->prekey_record[i], text + 2u * i);
		}
		return answer(reply, reply_cap, FZN_REPLY_OK, text, sizeof(text));
	}

	if (subject_peer(request, &rest, &rest_len)) {
		if (request->parsed == FZN_VERB_ADD && rest)
			return add_peer(admin, rest, rest_len, reply, reply_cap);
		if (request->parsed == FZN_VERB_REMOVE && rest)
			return remove_peer(admin, rest, rest_len, reply, reply_cap);
		if (request->parsed == FZN_VERB_LIST)
			return list_peers(admin, rest, rest_len, reply, reply_cap);
		if (request->parsed == FZN_VERB_REVOKE && rest && admin->revocations)
			return revoke_peer(admin, rest, rest_len, reply, reply_cap);
	}
	if ((request->parsed == FZN_VERB_ADD || request->parsed == FZN_VERB_REMOVE)
	    && subject_word(request, "root", &rest, &rest_len) && rest && admin->roots)
		return change_root(admin, request->parsed == FZN_VERB_REMOVE, rest, rest_len, reply,
		                   reply_cap);
	/* A KEY LOST OR STOLEN, sec 1831: marked by hand here, and found. */
	if (admin->roots && subject_word(request, "lost", &rest, &rest_len)) {
		if (request->parsed == FZN_VERB_LIST)
			return list_lost(admin, rest, rest_len, reply, reply_cap);
		if ((request->parsed == FZN_VERB_ADD || request->parsed == FZN_VERB_REMOVE) && rest)
			return change_lost(admin, request->parsed == FZN_VERB_REMOVE, rest, rest_len, reply,
			                   reply_cap);
	}
	if (request->parsed == FZN_VERB_REMOVE && subject_revocation(request, &rest, &rest_len)
	    && rest && admin->revocations)
		return unrevoke_peer(admin, rest, rest_len, reply, reply_cap);
	if (request->parsed == FZN_VERB_SET && subject_word(request, "quorum", &rest, &rest_len)
	    && rest && admin->roots)
		return set_quorum(admin, rest, rest_len, reply, reply_cap);
	/* THE ESTATE'S RETENTION RULES, sec 476: set as a root, read by any. */
	if (subject_word(request, "estate-retention", &rest, &rest_len) && admin->roots) {
		if (request->parsed == FZN_VERB_LIST)
			return list_estate_retention(admin, reply, reply_cap);
		if (request->parsed == FZN_VERB_ADD || request->parsed == FZN_VERB_REMOVE)
			return rule_changed(admin, request->parsed == FZN_VERB_ADD, rest, rest_len, reply,
			                    change_estate_retention(admin, request->parsed == FZN_VERB_ADD, rest,
			                                            rest_len, reply, reply_cap));
	}
	/* SUCCESSIONS, sec 499: re-keying a device, confirming another's
	 * re-key, and reading what is held. */
	if (request->parsed == FZN_VERB_ADD && subject_word(request, "succession", &rest, &rest_len)
	    && rest)
		return add_succession(admin, rest, rest_len, reply, reply_cap);
	if (request->parsed == FZN_VERB_LIST
	    && subject_word(request, "succession", &rest, &rest_len))
		return list_successions(admin, rest, rest_len, reply, reply_cap);
	if (request->parsed == FZN_VERB_LIST && subject_word(request, "vote", &rest, &rest_len))
		return rest && vote_from(rest, rest_len, &from) ? list_all_votes(admin, from, reply, reply_cap)
		       : rest                                   ? list_votes(admin, rest, rest_len, reply, reply_cap)
		                                                : list_all_votes(admin, 0u, reply, reply_cap);
	if (request->parsed == FZN_VERB_LIST && subject_word(request, "root", &rest, &rest_len)
	    && (!rest || vote_from(rest, rest_len, &from)) && admin->roots)
		return list_roots(admin, rest ? from : 0u, reply, reply_cap);
	/* ADMINS, sec 416: only on a node whose config names the capability. */
	if (admin->state->config.has_admin && request->parsed == FZN_VERB_GRANT
	    && subject_word(request, "admin", &rest, &rest_len) && rest)
		return grant_admin(admin, rest, rest_len, reply, reply_cap);
	if (admin->state->config.has_admin && request->parsed == FZN_VERB_ADD
	    && subject_word(request, "confirm", &rest, &rest_len) && rest && admin->revocations)
		return confirm_admin(admin, rest, rest_len, reply, reply_cap);
	/* THE RETENTION CAPABILITY, sec 567. */
	if (admin->state->config.has_retention && request->parsed == FZN_VERB_GRANT
	    && subject_word(request, "retention", &rest, &rest_len) && rest)
		return grant_retention(admin, rest, rest_len, reply, reply_cap);
	/* SHARES, sec 436: the grant is the pairing, so it is admin's; which
	 * subtrees it reaches is the notes' `add share`. */
	if (request->parsed == FZN_VERB_GRANT && subject_word(request, "share", &rest, &rest_len)
	    && rest)
		return grant_share(admin, rest, rest_len, reply, reply_cap);
	/* RECEIVED SHARES, sec 437: the node's own user only, reads included,
	 * as for contacts. */
	if ((request->parsed == FZN_VERB_ADD || request->parsed == FZN_VERB_LIST
	     || request->parsed == FZN_VERB_REMOVE)
	    && subject_word(request, "received", &rest, &rest_len)) {
		if (origin != FZN_ORIGIN_SAME_USER)
			return answer_text(reply, reply_cap, FZN_REPLY_DENIED,
			                   "shares need this node's own user");
		if (request->parsed == FZN_VERB_LIST)
			return list_received(admin, reply, reply_cap);
		if (!rest)
			return answer_text(reply, reply_cap, FZN_REPLY_MALFORMED,
			                   request->parsed == FZN_VERB_ADD
			                           ? "add received NAME HOST PORT PATH"
			                           : "remove received NAME");
		if (request->parsed == FZN_VERB_ADD)
			return accept_share(admin, rest, rest_len, reply, reply_cap);
		return remove_received(admin, rest, rest_len, reply, reply_cap);
	}
	/* CONTACTS, sec 435: the node's own user only, reads included. */
	if (subject_word(request, "contact", &rest, &rest_len)
	    && (request->parsed == FZN_VERB_ADD || request->parsed == FZN_VERB_REMOVE
	        || request->parsed == FZN_VERB_LIST)) {
		if (origin != FZN_ORIGIN_SAME_USER)
			return answer_text(reply, reply_cap, FZN_REPLY_DENIED,
			                   "contacts need this node's own user");
		if (request->parsed == FZN_VERB_ADD)
			return add_contact(admin, rest, rest_len, reply, reply_cap);
		if (request->parsed == FZN_VERB_REMOVE)
			return remove_contact(admin, rest, rest_len, reply, reply_cap);
		return list_contacts(admin, rest, rest_len, reply, reply_cap);
	}
	/* GROUPS, sec 626: as contacts, the node's own user only, and the
	 * verbs `node/groups.h`'s. */
	if (admin->groups) {
		size_t n;

		if (origin != FZN_ORIGIN_SAME_USER) {
			const uint8_t *g_rest = NULL;
			size_t g_len = 0;

			if (subject_word(request, "group", &g_rest, &g_len)
			    || subject_word(request, "member", &g_rest, &g_len)
			    || subject_word(request, "epoch", &g_rest, &g_len)
			    || ((request->parsed == FZN_VERB_ADD || request->parsed == FZN_VERB_REMOVE)
			        && subject_word(request, "admin", &g_rest, &g_len)))
				return answer_text(reply, reply_cap, FZN_REPLY_DENIED,
				                   "groups need this node's own user");
		} else {
#ifdef FZN_GROUPS_ON
			/* THE GROUP VERBS, a consumer service left out with
			 * FZN_GROUPS=0 (sec 856): group logs and lines are still
			 * synced, kept and relayed for the estate. */
			n = fzn_node_groups_local(admin->groups, request, reply, reply_cap);
			if (n)
				return n;
#else
			(void)n;
#endif
		}
	}
	/* RETENTION RULES, sec 475: the node's own user, whose logs they are. */
	{
		const uint8_t *r_rest = NULL;
		size_t r_len = 0;

		if (subject_word(request, "retention", &r_rest, &r_len)
		    && (request->parsed == FZN_VERB_ADD || request->parsed == FZN_VERB_REMOVE
		        || request->parsed == FZN_VERB_LIST)) {
			if (origin != FZN_ORIGIN_SAME_USER)
				return answer_text(reply, reply_cap, FZN_REPLY_DENIED,
				                   "retention rules need this node's own user");
			if (!admin->store || !admin->state->hash)
				return answer_text(reply, reply_cap, FZN_REPLY_ERROR,
				                   "this node keeps no rules");
			if (request->parsed == FZN_VERB_LIST)
				return list_retention(admin, reply, reply_cap);
			return rule_changed(admin, request->parsed == FZN_VERB_ADD, r_rest, r_len, reply,
			                    change_retention(admin, request->parsed == FZN_VERB_ADD, r_rest, r_len,
			                                     reply, reply_cap));
		}
	}
	/* NOTES, sec 431, when this node keeps them. */
	if (admin->notes_local) {
		size_t n = admin->notes_local(admin->notes_ctx, origin, request, reply, reply_cap);

		if (n)
			return n;
	}
	/* TEXTS, sec 424: the shelf's, when this node has one. */
	if (admin->text_local) {
		size_t n = admin->text_local(admin->text_ctx, origin, request, reply, reply_cap);

		if (n)
			return n;
	}
	/* FILES, sec 490: the store's, when this node has one. */
	if (admin->files_local) {
		size_t n = admin->files_local(admin->files_ctx, origin, request, reply, reply_cap);

		if (n)
			return n;
	}
	/* MESSAGES, sec 527, when this node keeps them. */
	if (admin->messages_local) {
		size_t n = admin->messages_local(admin->messages_ctx, origin, request, reply,
		                                 reply_cap);

		if (n)
			return n;
	}
	/* SETTINGS, sec 540, when this node keeps a journal. */
	if (admin->settings_local) {
		size_t n = admin->settings_local(admin->settings_ctx, origin, request, reply,
		                                 reply_cap);

		if (n)
			return n;
	}
	/* RECORDS, sec 814, when this node keeps them. */
	if (admin->records_local) {
		size_t n = admin->records_local(admin->records_ctx, origin, request, reply,
		                                reply_cap);

		if (n)
			return n;
	}
	/* AN EXTENSION'S, sec 673: last, so a verb fuzznet comes to answer is
	 * fuzznet's from then on. Its answer is held to the reply vocabulary
	 * and to one line, or a client would read what no fuzznet verb says. */
	if (admin->extension_local_from || admin->extension_local) {
		size_t n = admin->extension_local_from
		                   ? admin->extension_local_from(admin->extension_ctx, origin, peer,
		                                                 request, reply, reply_cap)
		                   : admin->extension_local(admin->extension_ctx, origin, request,
		                                            reply, reply_cap);
		const uint8_t *detail = NULL;
		size_t detail_len = 0;

		if (n > reply_cap || (n && (reply[n - 1u] != '\n'
		                            || memchr(reply, '\n', n - 1u) != NULL
		                            || fzn_reply_of((const uint8_t *)reply, n - 1u, &detail,
		                                            &detail_len) == FZN_REPLY_NONE)))
			return answer_text(reply, reply_cap, FZN_REPLY_ERROR,
			                   "the extension's answer is not a reply");
		if (n)
			return n;
	}

	return answer_text(reply, reply_cap, FZN_REPLY_UNSUPPORTED, NULL);
}

/* WHETHER `sender` MAY RUN THIS NODE'S VERBS REMOTELY, sec 543: as the estate's rules say,
 * where they say anything of it (sec 1888); else only where
 * this host's setting `remote/admin` is in force as on (`on`, or `1` since
 * sec 686), and only for a
 * sender judged an admin or a root -- as a setting's setter is judged, by
 * the same call. Off on a node without settings. */
static int remote_admin(const fzn_node_admin_t *admin, const uint8_t *sender)
{
	static const char KEY[] = "remote/admin";
	uint8_t value[FZN_SETTING_VALUE_MAX];
	fzn_setting_rank_t rank;
	size_t len = 0;
	int said;

	/* THE ESTATE'S RULES FIRST, where they say anything of it, sec 1888. */
	if (sender && admin->remote_rule && (said = admin->remote_rule(admin->remote_rule_ctx, sender)) >= 0)
		return said;
	if (!admin->settings || !admin->settings->apply || !sender || !admin->id
	    || !fzn_node_settings_get(admin->settings, FZN_SCOPE_HOST, admin->id->pubkey,
	                              (const uint8_t *)KEY, sizeof(KEY) - 1u, value, &len, &rank)
	    || fzn_schema_flag(value, len) != 1)
		return 0;
	return fzn_node_apply_rank(admin->settings->apply, sender, FZN_SCOPE_HOST, admin->id->pubkey,
	                           &rank)
	               == 1
	       && rank >= FZN_SETTING_RANK_ADMIN;
}

int fzn_node_admin_remote_allowed(const fzn_node_admin_t *admin, const uint8_t sender[FZN_PUBKEY_LEN])
{
	return admin && sender && remote_admin(admin, sender);
}

/* THIS USER'S ROOT, as its groups know it: the root its host acts for. */
static int self_root(const fzn_node_admin_t *admin, uint8_t root[FZN_PUBKEY_LEN])
{
	static fzn_contact_device_t own;

	if (!admin->groups || !admin->groups->signer
	    || !admin->groups->signer(admin->groups->signer_ctx, &own))
		return 0;
	memcpy(root, own.owner, FZN_PUBKEY_LEN);
	return 1;
}

/* WHOSE `host` IS as one of this user's groups lists it, sec 630. NOBODY'S, as a contact
 * is, where it is marked lost here or is a contact's own first host their others took back
 * (sec 1977): refused as the contact, it was served here as the member what was shared with
 * the group. */
static int group_host_owner(const fzn_node_admin_t *admin, const uint8_t *host,
                            uint8_t owner[FZN_PUBKEY_LEN])
{
	uint8_t self[FZN_PUBKEY_LEN];

	if ((admin->roots && fzn_root_view_hand_cut(&admin->roots->view, host))
	    || (admin->contact_first_gone && admin->contact_first_gone(admin->contact_first_gone_ctx, host)))
		return 0;
	return admin->store && self_root(admin, self)
	       && memcmp(self, host, FZN_PUBKEY_LEN) != 0
	       && fzn_node_group_host_owner(admin->store, self, host, owner);
}

static int pair_device(fzn_node_admin_t *admin, const fzn_contact_device_t *d, int group,
                       const char **why);

int fzn_node_admin_pair_contact_device(fzn_node_admin_t *admin, const fzn_contact_device_t *d,
                                       const char **why)
{
	return pair_device(admin, d, 0, why);
}

int fzn_node_admin_pair_group_host(fzn_node_admin_t *admin, const fzn_contact_device_t *d,
                                   const char **why)
{
	return pair_device(admin, d, 1, why);
}

static int pair_device(fzn_node_admin_t *admin, const fzn_contact_device_t *d, int group,
                       const char **why)
{
	uint8_t owner[FZN_PUBKEY_LEN];
	static uint8_t card[FZN_PROVISION_MAX_LEN];
	fzn_prekey_record_t record;
	fzn_node_pair_err_t perr;
	size_t card_len = 0, loaded = 0, i;
	uint64_t now;

	if (why)
		*why = NULL;
	if (!admin || !admin->id || !admin->state || !admin->store || !admin->peers || !d
	    || fzn_prekey_open(d->record, FZN_PREKEY_LEN_TOTAL, &record) != FZN_PREKEY_OK)
		return -1;
	for (i = 0; i < admin->state->peer_count; i++)
		if (fzn_ct_memeq(admin->state->peers[i].sender, record.host, FZN_PUBKEY_LEN))
			return 0;
	if (!admin->state->config.has_share) {
		if (why)
			*why = "this node shares nothing, so has no contact capability to grant";
		return -1;
	}
	if (group ? !group_host_owner(admin, record.host, owner)
	                    || memcmp(owner, d->owner, FZN_PUBKEY_LEN) != 0
	          : !fzn_node_admin_contact_stands(admin, d->owner)) {
		if (why)
			*why = group ? "no group held here lists it for its owner"
			             : "its owner is no contact standing here";
		return -1;
	}
	/* A MEMBER IS PAIRED AS ONE: a contact's chain would replace its grant. */
	if (is_member(admin, record.host)) {
		if (why)
			*why = "a member of this estate, not a contact's device";
		return -1;
	}
	now = admin->state->clock ? admin->state->clock() : 0u;
	perr = fzn_node_pair(admin->id, admin->id->pubkey, &admin->state->config.share_capability,
	                     NULL, 0, admin->store, record, now, now + admin->card_lifetime, card,
	                     sizeof(card), &card_len);
	fzn_wipe(card, sizeof(card));
	if (perr != FZN_NODE_PAIR_OK) {
		if (why)
			*why = fzn_node_pair_err_str(perr);
		return -1;
	}
	if (reload_peers(admin, &loaded)
	    != FZN_PERSIST_OK) {
		if (why)
			*why = "paired and saved, and the running peer set did not reload";
		return -1;
	}
	admin->state->peers = admin->peers;
	admin->state->peer_count = loaded;
	return 1;
}

int fzn_node_admin_pair_client(fzn_node_admin_t *admin, const uint8_t record_bytes[FZN_PREKEY_LEN_TOTAL], uint8_t *card,
                               size_t card_cap, size_t *card_len, const char **why)
{
	fzn_prekey_record_t record;
	fzn_node_pair_err_t perr;
	size_t loaded = 0;
	uint64_t now;

	if (why)
		*why = NULL;
	if (!admin || !admin->id || !admin->state || !admin->store || !admin->peers || !record_bytes || !card || !card_len
	    || fzn_prekey_open(record_bytes, FZN_PREKEY_LEN_TOTAL, &record) != FZN_PREKEY_OK
	    || fzn_prekey_verify(record, admin->id->sign) != FZN_PREKEY_OK) {
		if (why)
			*why = "that is no app's code: a prekey record, signed by its key";
		return -1;
	}
	if (!admin->state->config.has_share) {
		if (why)
			*why = "this node shares nothing, so has no capability to grant one that holds nothing";
		return -1;
	}
	/* NOBODY WHO IS SOMEBODY ELSE ALREADY: a member's grant, or a contact's device's pairing,
	 * would be lost under a client's. */
	if (is_member(admin, record.host) || fzn_ct_memeq(record.host, admin->id->pubkey, FZN_PUBKEY_LEN)) {
		if (why)
			*why = "a member of this estate, not an app";
		return -1;
	}
	if (fzn_node_find_peer(admin->state->peers, admin->state->peer_count, record.host)) {
		if (why)
			*why = "already paired here, as a contact's device or a client";
		return -1;
	}
	now = admin->state->clock ? admin->state->clock() : 0u;
	perr = fzn_node_pair(admin->id, admin->id->pubkey, &admin->state->config.share_capability, NULL, 0, admin->store, record, now,
	                     now + admin->card_lifetime, card, card_cap, card_len);
	if (perr != FZN_NODE_PAIR_OK) {
		if (why)
			*why = fzn_node_pair_err_str(perr);
		return -1;
	}
	if (reload_peers(admin, &loaded) != FZN_PERSIST_OK) {
		if (why)
			*why = "paired and saved, and the running peer set did not reload";
		return -1;
	}
	admin->state->peers = admin->peers;
	admin->state->peer_count = loaded;
	return 1;
}

int fzn_node_admin_unpair_contact_device(fzn_node_admin_t *admin,
                                         const uint8_t key[FZN_PUBKEY_LEN])
{
	size_t loaded = 0;

	if (!admin || !admin->state || !admin->store || !admin->peers || !key)
		return -1;
	if (!fzn_node_find_peer(admin->state->peers, admin->state->peer_count, key)
	    || is_member(admin, key))
		return 0;
	if (fzn_node_peer_remove(admin->store, key) != FZN_PERSIST_OK)
		return -1;
	/* THE STORE FIRST, THEN THE LIVE SET, as `remove peer` has it. */
	if (reload_peers(admin, &loaded) != FZN_PERSIST_OK)
		return -1;
	admin->state->peers = admin->peers;
	admin->state->peer_count = loaded;
	return 1;
}

int fzn_node_admin_contact_of(const fzn_node_admin_t *admin, const uint8_t sender[FZN_PUBKEY_LEN],
                              uint8_t owner[FZN_PUBKEY_LEN])
{
	fzn_contact_device_t d;

	if (!admin || !sender || !owner)
		return 0;
	/* ONE MARKED LOST HERE is nobody's, a contact's device as one of this
	 * user's own (sec 1831): it was refused by every chain of this estate,
	 * and a contact's is under none. */
	if (admin->roots && fzn_root_view_hand_cut(&admin->roots->view, sender))
		return 0;
	if (fzn_node_admin_contact_stands(admin, sender)) {
		if (admin->contact_first_gone && admin->contact_first_gone(admin->contact_first_gone_ctx, sender))
			return 0;
		memcpy(owner, sender, FZN_PUBKEY_LEN);
		return 1;
	}
	if (!admin->store
	    || fzn_contact_device_get(admin->store, sender, &d) != FZN_CONTACT_DEVICE_OK
	    || !fzn_node_admin_contact_stands(admin, d.owner))
		return 0;
	memcpy(owner, d.owner, FZN_PUBKEY_LEN);
	return 1;
}

int fzn_node_admin_contact_removed(const fzn_node_admin_t *admin,
                                   const uint8_t key[FZN_PUBKEY_LEN])
{
	fzn_roster_state_t standing;

	if (!admin || !key || !admin->roster)
		return 0;
	standing = fzn_node_roster_standing(admin->roster, key, admin->revocations, roster_k(admin));
	return standing == FZN_ROSTER_SUSPENDED || standing == FZN_ROSTER_RETIRED;
}

int fzn_node_admin_contact_stands(const fzn_node_admin_t *admin,
                                  const uint8_t key[FZN_PUBKEY_LEN])
{
	fzn_contact_t still;

	if (!admin || !key || !admin->store
	    || fzn_contact_get(admin->store, key, &still) != FZN_CONTACT_OK)
		return 0;
	/* AND ACTIVE ON THE ROSTER, sec 489: removed on any member of the
	 * estate is removed here, whatever this node's name book says. */
	return !admin->roster
	       || fzn_node_roster_standing(admin->roster, key, admin->revocations, roster_k(admin))
	                  == FZN_ROSTER_ACTIVE;
}

/* A PEER REFUSED IN ITS OWN TONGUE, sec 1078: a binary request with a STATUS,
 * and a text verb -- `get routing` and `get address`, and an admin's verbs,
 * until sec 1061 moves them -- with the line it reads. */
static size_t refuse(const fzn_opened_t *req, uint8_t *reply, size_t cap, fzn_reply_t kind,
                     fzn_status_t code, const char *why)
{
	if (req->payload && req->payload_len && req->payload[0] >= 'a' && req->payload[0] <= 'z')
		return answer_text((char *)reply, cap, kind, why);
	return fzn_status_write(reply, cap, code, why);
}

size_t fzn_node_admin_remote(void *ctx, fzn_node_remote_result_t result,
                             const fzn_opened_t *req, uint8_t *reply, size_t reply_cap)
{
	fzn_node_admin_t *admin = (fzn_node_admin_t *)ctx;
	char *out = (char *)reply;
	fzn_request_t request;
	const uint8_t *line, *rest;
	size_t line_len, rest_len;

	if (!admin || !admin->state || !req || !reply || result != FZN_NODE_REMOTE_GRANTED)
		return 0;

	/* THE CAUSES OFF FIRST, sec 462: whatever the request is -- a verb, a
	 * notes sync message, a text's span, a contact's -- it may come in an
	 * envelope naming the entries it was made for, and is handled as the
	 * request inside. An envelope that does not read is refused rather than
	 * handled as bytes nobody sent. */
	if (req->payload) {
		static fzn_opened_t inner;
		fzn_entry_name_t cause, origin;
		uint8_t rule[FZN_CAUSE_RULE_LEN];
		int ruled = 0, named = 0;
		const uint8_t *in = NULL;
		size_t in_len = 0;
		/* AND THE RULE IT WAS MADE FOR, sec 2068, off with them: the daemon
		 * counted what it serves against the rule before handing it here. */
		fzn_cause_err_t cerr = fzn_cause_open(req->payload, req->payload_len, rule, &ruled, &cause,
		                                      &origin, &named, &in, &in_len);

		if (cerr == FZN_CAUSE_ERR_MALFORMED)
			return fzn_status_write(reply, reply_cap, FZN_STATUS_MALFORMED,
			                        "the request's causes do not read");
		if (cerr == FZN_CAUSE_OK) {
			inner = *req;
			inner.payload = in;
			inner.payload_len = in_len;
			if (admin->caused && named)
				admin->caused(admin->caused_ctx, req->sender, &cause, &origin);
			req = &inner;
		}
	}

	/* WHERE THIS PEER WAS SEEN, sec 621: the address its request came from,
	 * told to any peer granted -- member or contact -- since it is the
	 * peer's own and costs one line. fuzzypickles' reflexive observation,
	 * inside a session here, so it needs no padding against amplification:
	 * nobody without a session is answered at all. */
	/* ADDRESS_ASK answered ADDRESS, sec 1081, where it was the verb `get address`
	 * answered `ok HOST PORT`. */
	if (req->payload && admin->state->asking_from && req->payload_len == 2u
	    && req->payload[0] == FZN_CMD_REACH && req->payload[1] == FZN_SUBCMD_REACH_ADDRESS_ASK) {
		char host[FZN_UDP_HOST_MAX];
		uint16_t port = 0;
		uint32_t wrote = 0;

		/* NOT OFF A STREAM, sec 1898: that address is this machine's own, and the asker
		 * would give it out as a place to be found. */
		if (fzn_udp_addr_text(admin->state->asking_from, host, &port) != FZN_UDP_OK || !port || fzn_stream_is(host)
		    || reply_cap > UINT32_MAX
		    || fzn_address_message_build(reply, (uint32_t)reply_cap, FZN_CMD_REACH,
		                                 FZN_SUBCMD_REACH_ADDRESS, (const uint8_t *)host,
		                                 (uint32_t)strlen(host), port, &wrote)
		               != SITU_OK)
			return fzn_status_write(reply, reply_cap, FZN_STATUS_ERROR,
			                        "the address it came from will not read");
		return wrote;
	}

	/* NOT HEARD YET, sec 2331: one that asks as a contact's, or a member's of a group, may
	 * have been taken back by its person while this host was not here to be told. Before all
	 * that is served to them, a frame passed on among it. */
	if (fzn_node_request_shared(&admin->state->config, req->capability) && admin->contacts_wait
	    && admin->contacts_wait(admin->contacts_wait_ctx))
		return fzn_status_write(reply, reply_cap, FZN_STATUS_BUSY, "has yet to hear which devices were taken back");

	/* A FRAME TO RELAY, sec 622: asked of member and contact alike, so
	 * here, before the two part. */
	if (admin->relay_remote && req->payload) {
		size_t n = admin->relay_remote(admin->relay_ctx, req->sender, req->payload,
		                               req->payload_len, reply, reply_cap);

		if (n)
			return n;
	}

	/* AN EXTENSION'S, sec 674 and 1085: its CMD, every SUBCMD its own,
	 * handed to the extension and to nothing else, member and contact alike --
	 * whether it is a contact is said, and the extension decides. */
	if (req->payload && req->payload_len >= 2u && req->payload[0] == FZN_CMD_EXTENSION) {
		int shared = fzn_node_request_shared(&admin->state->config, req->capability);
		uint8_t whose[FZN_PUBKEY_LEN];
		size_t n;

		/* A CONTACT ONLY WHILE IT STANDS, sec 454 and 700: the extension is
		 * told "a contact" and nothing more, so it cannot tell a removed
		 * one, which every other contact hook refuses. */
		if (shared && !fzn_node_admin_contact_of(admin, req->sender, whose)
		    && !group_host_owner(admin, req->sender, whose))
			return fzn_status_write(reply, reply_cap, FZN_STATUS_DENIED, "no longer a contact");
		n = admin->extension_remote
		    ? admin->extension_remote(admin->extension_ctx, req->sender, shared, req->payload,
		                              req->payload_len, reply, reply_cap)
		    : 0u;

		if (n > reply_cap)
			return fzn_status_write(reply, reply_cap, FZN_STATUS_ERROR,
			                        "the extension's answer is longer than the reply");
		return n ? n : fzn_status_write(reply, reply_cap, FZN_STATUS_UNSUPPORTED,
		                                "no extension here takes that type");
	}

	/* A CONTACT, granted the share capability and nothing else, sec 436:
	 * the notes sync messages over what is shared with it, and no verb,
	 * no shelf, no status. Asked of the same predicate the authorisation
	 * asked, so a request is answered as what it was granted as. */
	if (fzn_node_request_shared(&admin->state->config, req->capability)) {
		size_t n = 0;

		/* A REMOVED CONTACT IS SUSPENDED AT ONCE, sec 454, as sec 394 has
		 * the holder decide for removal: nothing is served to a key the
		 * contact list no longer holds, though its grant and its share
		 * rows stay -- nothing is deleted, and adding it back serves it
		 * again. */
		/* OR A DEVICE OF ONE, sec 614: kept as a contact's device, its
		 * owner standing. */
		uint8_t owner[FZN_PUBKEY_LEN];
		int contact = fzn_node_admin_contact_of(admin, req->sender, owner);

		/* OR A HOST OF A MEMBER of one of this user's groups, sec 630:
		 * served what is shared with its member, and nothing a contact's
		 * own is. */
		if (!contact && !group_host_owner(admin, req->sender, owner))
			return refuse(req, reply, reply_cap, FZN_REPLY_DENIED, FZN_STATUS_DENIED,
			              "no longer a contact");
		/* ITS USER'S DEVICES, AND THIS ESTATE'S HOSTS, sec 614. */
		if (contact && admin->contact_devices && req->payload) {
			admin->contact_devices_from = req->sender;
			n = admin->contact_devices(admin->contact_devices_ctx, owner, req->payload,
			                           req->payload_len, reply, reply_cap);
			admin->contact_devices_from = NULL;
		}
		/* A LINE IT DELIVERS, sec 613, filed under the contact it
		 * speaks for. */
		if (!n && contact && admin->messages_contact && req->payload) {
			admin->messages_contact_from = req->sender;
			n = admin->messages_contact(admin->messages_contact_ctx, owner, req->payload,
			                            req->payload_len, reply, reply_cap);
			admin->messages_contact_from = NULL;
		}
		/* WHERE THIS USER MAY BE REACHED, sec 611, when it advertises. */
		if (!n && contact && admin->routing_remote && req->payload)
			n = admin->routing_remote(admin->routing_ctx, req->sender, 1, req->payload,
			                          req->payload_len, reply, reply_cap);
		/* WHAT IS SHARED, asked as the user the host speaks for, sec 630:
		 * a share names a user, or a group of users, and any of its hosts
		 * asks. */
		if (!n && admin->notes_remote && req->payload)
			n = admin->notes_remote(admin->notes_ctx, owner, 1, req->payload,
			                        req->payload_len, reply, reply_cap);
		/* ITS NOTES' TEXTS, sec 438, and no other blob. */
		if (!n && admin->text_shared && req->payload)
			n = admin->text_shared(admin->text_shared_ctx, owner, req->payload,
			                       req->payload_len, reply, reply_cap);
		/* THE FILES PUBLIC OR SHARED WITH IT, sec 493. */
		if (!n && admin->files_shared && req->payload)
			n = admin->files_shared(admin->files_ctx, owner, req->payload,
			                        req->payload_len, reply, reply_cap);
		return n ? n
		         : refuse(req, reply, reply_cap, FZN_REPLY_DENIED, FZN_STATUS_DENIED,
		                  "a contact may only fetch what is shared with it");
	}

	/* THE CONTACT DEVICES ANOTHER MEMBER KEPT, sec 614, asked so what one
	 * member learned reaches the rest. Contacts never reach here. */
	if (admin->contact_devices && req->payload) {
		size_t n;

		admin->contact_devices_member = req->sender;
		n = admin->contact_devices(admin->contact_devices_ctx, NULL, req->payload, req->payload_len, reply, reply_cap);
		admin->contact_devices_member = NULL;
		if (n)
			return n;
	}

	/* A LOG GATHERED, sec 463: a member's query for this host's log,
	 * answered or refused by the hook as the host's scope says; 0 for what
	 * is not one. Contacts never reach here. */
	if (admin->logs_remote && req->payload) {
		size_t n = admin->logs_remote(admin->logs_ctx, req->sender, req->payload,
		                              req->payload_len, reply, reply_cap);

		if (n)
			return n;
	}

	/* A MACHINE'S LOAD WATCHED, sec 1867, by a member. */
	if (admin->load_remote && req->payload) {
		size_t n = admin->load_remote(admin->load_ctx, req->sender, req->payload,
		                              req->payload_len, reply, reply_cap);

		if (n)
			return n;
	}

	/* A CONNECTION PAID BY AMOUNT NO LONGER, sec 2400, by a member. */
	if (admin->metered_word && req->payload) {
		size_t n = admin->metered_word(admin->metered_ctx, req->sender, req->payload,
		                               req->payload_len, reply, reply_cap);

		if (n)
			return n;
	}

	/* A FILE CATALOG, sec 2056, to a member it is granted to. */
	if (admin->file_catalog_remote && req->payload) {
		size_t n = admin->file_catalog_remote(admin->file_catalog_ctx, req->sender, req->payload,
		                                      req->payload_len, reply, reply_cap);

		if (n)
			return n;
	}

	/* THE ESTATE'S ROUTING MANIFEST, sec 611, to a member. */
	if (admin->routing_remote && req->payload) {
		size_t n = admin->routing_remote(admin->routing_ctx, req->sender, 0, req->payload,
		                                 req->payload_len, reply, reply_cap);

		if (n)
			return n;
	}

	/* A BLOB MESSAGE, before the line is split: its first byte is its CMD,
	 * FZN_CMD_FILES, below any verb's first letter, so the shelf
	 * recognises it or returns 0 and the verbs follow. sec 424. */
	if (admin->text_remote && req->payload) {
		size_t n = admin->text_remote(admin->text_ctx, req->payload, req->payload_len, reply,
		                              reply_cap);

		if (n)
			return n;
	}

	/* A JOURNAL MESSAGE, FZN_CMD_EXCHANGE, the same way. sec 501; 1047. */
	if (admin->journal_remote && req->payload) {
		size_t n = admin->journal_remote(admin->journal_ctx, req->payload, req->payload_len,
		                                 reply, reply_cap);

		if (n)
			return n;
	}

	/* A RECONCILIATION MESSAGE, FZN_CMD_RECONCILE, the same way. sec 551. */
	if (admin->holdings_remote && req->payload) {
		size_t n = admin->holdings_remote(admin->holdings_ctx, req->sender, req->payload,
		                                  req->payload_len, reply, reply_cap);

		if (n)
			return n;
	}

	/* A NOTES SYNC MESSAGE, FZN_CMD_NOTES, the same way. sec 432; 1085. */
	if (admin->notes_remote && req->payload) {
		size_t n = admin->notes_remote(admin->notes_ctx, req->sender, 0, req->payload,
		                               req->payload_len, reply, reply_cap);

		if (n)
			return n;
	}
	/* A MEMBER'S CONVERSATION KEYS, FZN_CMD_MESSAGES. sec 527; 1085.
	 * Below the contact branch, so a contact never reaches them. */
	if (admin->messages_remote && req->payload) {
		size_t n = admin->messages_remote(admin->messages_ctx, req->sender, req->payload,
		                                  req->payload_len, reply, reply_cap);

		if (n)
			return n;
	}
	/* THE ESTATE'S MEMBERS, with the chains this node holds for them, for
	 * a member admitting their notes. sec 445. */
	if (req->payload) {
		size_t n = fzn_node_members_answer(&admin->state->config, admin->state->peers,
		                                   admin->state->peer_count, req->payload,
		                                   req->payload_len, reply, reply_cap);

		if (n)
			return n;
	}

	/* ONE LINE: the payload, with the terminator a local caller's framer
	 * would have stripped removed here if it was sent. */
	line = req->payload;
	line_len = req->payload_len;
	if (line_len && line[line_len - 1u] == '\n')
		line_len--;
	if (!line || !fzn_vocabulary_split(line, line_len, &request))
		return answer_text(out, reply_cap, FZN_REPLY_MALFORMED, NULL);

	if (request.parsed != FZN_VERB_STATUS && remote_admin(admin, req->sender)) {
		/* EVERY VERB, as this node's own user's, sec 543: the holder's of
		 * 2026-10-08, on a node configured to take them from an admin. */
		if (admin->remote_ran) {
			size_t said = 0, words = 0;

			while (said < line_len && words < 2u) {
				if (line[said] == ' ' && (said == 0u || line[said - 1u] != ' '))
					words++;
				if (words < 2u)
					said++;
			}
			admin->remote_ran(admin->remote_ran_ctx, req->sender, line, said);
		}
		return fzn_node_admin_handle(admin, FZN_AUTHZ_GRANTED_BY_CHAIN, FZN_ORIGIN_SAME_USER, NULL,
		                             &request, out, reply_cap);
	}
	if (fzn_verb_mutates(request.parsed))
		return answer_text(out, reply_cap, FZN_REPLY_DENIED,
		                   "a remote caller may not change this node");
	if (request.parsed == FZN_VERB_STATUS)
		return fzn_node_status_line(FZN_AUTHZ_GRANTED_BY_CHAIN, FZN_ORIGIN_REMOTE, out,
		                            reply_cap);
	if (request.parsed == FZN_VERB_LIST && subject_peer(&request, &rest, &rest_len))
		return list_peers(admin, rest, rest_len, out, reply_cap);
	/* THE ESTATE'S ACTS TRAVEL IN THE JOURNAL, sec 505: `get vote`, `get
	 * root` and `get revocation` are gone, and a journal message is
	 * answered above. */
	return answer_text(out, reply_cap, FZN_REPLY_UNSUPPORTED, NULL);
}
