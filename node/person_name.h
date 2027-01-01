/*
 * WHAT A PERSON CALLS THEMSELVES, sec 2267: one signed statement for each person
 * in a group with this user, and this user's own, kept in persist slot
 * FZN_PERSIST_PERSON_NAME under the person's root key, and laid out as
 * `node/person_name_record.situ`. The messages that carry them are here too.
 *
 * IT IS THEIR WORD AND NOTHING MORE. Anybody may call themselves anything, so a
 * name from here is shown as one somebody gave themselves, never as a contact's,
 * and nothing is decided by it.
 *
 * SIGNED BY A HOST OF THEIRS and passed on by any member's, so that it comes
 * although none of theirs is ever met. That the host is theirs, and has not been
 * taken out, is the group's log to say: the caller judges it, each time.
 *
 * OF TWO the greater version stands, and of one version the greater name, so that
 * every host settles alike.
 */
#ifndef FZN_NODE_PERSON_NAME_H
#define FZN_NODE_PERSON_NAME_H

#include <stddef.h>
#include <stdint.h>

#include "../chain/chain.h"
#include "../persist/persist.h"
#include "../session/commitment.h"
#include "group_log.h"

#define FZN_PERSON_NAME_LEN_MAX 32u
/* A statement in bytes, without a name and with the longest. */
#define FZN_PERSON_NAME_RECORD_MIN 139u
#define FZN_PERSON_NAME_RECORD_MAX (FZN_PERSON_NAME_RECORD_MIN + FZN_PERSON_NAME_LEN_MAX)
/* A VERSION SO FAR AHEAD OF THIS HOST'S CLOCK, in seconds, is refused: one dated
 * at the end of time would stand for ever. */
#define FZN_PERSON_NAME_AHEAD_S 86400u

#define FZN_GROUP_NAMES_SUMS 16u
#define FZN_GROUP_NAMES_SUM_LEN 8u
/* How many an asking carries at most. */
#define FZN_GROUP_NAMES_TOLD_MAX 32u
#define FZN_GROUP_NAMES_ASK_MAX (163u + FZN_GROUP_NAMES_TOLD_MAX * FZN_PERSON_NAME_RECORD_MAX)

typedef struct fzn_person_name {
	uint8_t root[FZN_PUBKEY_LEN], host[FZN_PUBKEY_LEN];
	uint64_t at;
	uint8_t name_len; /* 0 for one who took theirs back */
	char name[FZN_PERSON_NAME_LEN_MAX + 1u];
	uint8_t sig[FZN_SIG_LEN];
	/* THIS RUN'S: when it was learned, by the table's count; 0 for one read from the store. */
	uint64_t gen;
} fzn_person_name_t;

typedef struct fzn_person_names {
	const fzn_persist_ops_t *store;
	fzn_person_name_t *row;
	size_t n, cap;
	size_t unread; /* rows that would not read, or had no room */
	uint64_t gen;  /* counts every change */
	int loaded;
} fzn_person_names_t;

typedef enum fzn_person_name_err {
	FZN_PERSON_NAME_OK = 0,   /* kept, and another than before */
	FZN_PERSON_NAME_SAME = 1, /* the one held says as much, or more */
	FZN_PERSON_NAME_MALFORMED = -1,
	FZN_PERSON_NAME_REFUSED = -2, /* not signed by its host, or dated ahead */
	FZN_PERSON_NAME_BACKEND = -3
} fzn_person_name_err_t;

/* ONE STATEMENT, signed as `n->host`: 0 where the signer will not, or the name is none. */
int fzn_person_name_sign(fzn_person_name_t *n, const fzn_sign_ops_t *sign);
size_t fzn_person_name_encode(const fzn_person_name_t *n, uint8_t *out, size_t cap);
/* 1 where `bytes` are one, whole, and its name a name or none. The signature is not judged. */
int fzn_person_name_decode(const uint8_t *bytes, size_t len, fzn_person_name_t *out);

/* ABOVE 0 where `a` stands over `b`, below where `b` does, 0 where they say the same. */
int fzn_person_name_cmp(const fzn_person_name_t *a, const fzn_person_name_t *b);

/* THE ROW OF `root`, NULL for none; good until the next that keeps or lets go of one. */
const fzn_person_name_t *fzn_person_name_of(fzn_person_names_t *t, const uint8_t root[FZN_PUBKEY_LEN]);

/* `n` KEPT where it stands over the one held, its signature checked, at `now` in seconds. That
 * its host is its person's is the caller's to have judged. `over` 1 puts it in place of one that
 * says the same, or more, and whose own host is no longer theirs. */
fzn_person_name_err_t fzn_person_name_keep(fzn_person_names_t *t, const fzn_person_name_t *n, const fzn_sign_ops_t *sign,
                                           uint64_t now, int over);
/* NOBODY'S ANY MORE: 1 where a row went, 0 where there was none, -1 where the store would not. */
int fzn_person_name_forget(fzn_person_names_t *t, const uint8_t root[FZN_PUBKEY_LEN]);
void fzn_person_names_free(fzn_person_names_t *t);

/* ---- a group's ------------------------------------------------------------ */

/* WHETHER `n` COUNTS in the group asked of: its person is a member and its host theirs. */
typedef int (*fzn_person_name_counts_fn)(void *ctx, const fzn_person_name_t *n);

/* WHETHER `n` is somebody's in `g`, said by a host `g`'s log lists as theirs: a host listed for
 * another says nothing of them, nor does one taken out. */
int fzn_person_name_in_group(const fzn_group_t *g, const fzn_person_name_t *n);

/* THE SUMS of every row that counts. 0 where a hash will not. */
int fzn_group_names_sums(fzn_person_names_t *t, const fzn_hash_ops_t *hash, fzn_person_name_counts_fn counts, void *ctx,
                         uint8_t sums[FZN_GROUP_NAMES_SUMS][FZN_GROUP_NAMES_SUM_LEN]);

/* ASKED: the group, the sums, the name of `own`, NULL for nobody's, and every row that counts
 * learned after `since`, as many as an asking carries. Each answers a length, 0 where it would not fit. */
size_t fzn_group_names_ask(fzn_person_names_t *t, const uint8_t group[32],
                           const uint8_t sums[FZN_GROUP_NAMES_SUMS][FZN_GROUP_NAMES_SUM_LEN], const uint8_t *own, uint64_t since,
                           fzn_person_name_counts_fn counts, void *ctx, uint8_t *out, size_t cap);
/* ANSWERED: every row that counts of each sum that is another than `theirs`. */
size_t fzn_group_names_answer(fzn_person_names_t *t, const uint8_t ours[FZN_GROUP_NAMES_SUMS][FZN_GROUP_NAMES_SUM_LEN],
                              const uint8_t theirs[FZN_GROUP_NAMES_SUMS][FZN_GROUP_NAMES_SUM_LEN],
                              fzn_person_name_counts_fn counts, void *ctx, uint8_t *out, size_t cap);

/* EACH STATEMENT of an asking, or of an answer, in turn to `each`. 1 where the message is one,
 * whole; the group and the sums are into it, and `more` says that some did not fit. */
typedef void (*fzn_person_name_each_fn)(void *ctx, const fzn_person_name_t *n);
int fzn_group_names_ask_read(const uint8_t *msg, size_t len, const uint8_t **group, const uint8_t **sums);
int fzn_group_names_each(const uint8_t *msg, size_t len, fzn_person_name_each_fn each, void *ctx, int *more);

#endif
