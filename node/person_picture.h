/*
 * A PERSON'S PICTURE, sec 2225: this person's own and each contact's, one row
 * each in persist slot FZN_PERSIST_PERSON_PICTURE, laid out as
 * `node/person_picture_row.situ`: a contact's under their root key, this
 * person's under zeros. The messages that carry one are here too, laid out in
 * `node/contact_devices_wire.situ`.
 *
 * A WORD is which picture a person has: the hash of its bytes, zeros for none,
 * and the version of the setting that says so. Of two words the greater
 * version stands, and of one version the greater hash, so that a person's
 * hosts and their contacts' settle alike.
 *
 * NOTHING HERE DECODES ONE. A contact's bytes are held to a length, to the hash
 * they were announced by, and to beginning as a JPEG or a PNG does; what they
 * are beyond that is the viewer's to find out, with its own limits.
 *
 * A GROUP'S, sec 2265, is kept alike in a table of its own (`slot`), by the group's
 * id: which one it is the group's log says, so the word given always stands.
 *
 * IN MEMORY only what each is, read once; the bytes are read from the store
 * when they are asked for.
 */
#ifndef FZN_NODE_PERSON_PICTURE_H
#define FZN_NODE_PERSON_PICTURE_H

#include <stddef.h>
#include <stdint.h>

#include "../persist/persist.h"
#include "../session/commitment.h"

#define FZN_PERSON_PICTURE_MAX 49152u
#define FZN_PERSON_PICTURE_HASH_LEN 32u
/* AN OLDER WORD IS TAKEN when a contact's hosts say it this many times running:
 * the newer one may have been a device's that they took out since. */
#define FZN_PERSON_PICTURE_OLDER_TIMES 2u

#define FZN_PERSON_PICTURE_ASK_LEN 34u
#define FZN_PERSON_PICTURE_NEWS_LEN 42u
#define FZN_PERSON_PICTURE_ANSWER_MAX (43u + FZN_PERSON_PICTURE_MAX)

/* THE KEY of this person's own. */
extern const uint8_t fzn_person_picture_own[FZN_PUBKEY_LEN];

typedef struct fzn_person_picture {
	uint8_t key[FZN_PUBKEY_LEN];
	uint64_t at;
	uint8_t hash[FZN_PERSON_PICTURE_HASH_LEN];
	uint32_t len; /* 0 for a person who has none */
	int kept; /* in the store, and not only seated here */
	/* THIS RUN'S: how many times running an older word was said, and the
	 * caller's, when to ask again and whether there is news to ask for. */
	unsigned older;
	uint64_t ask_ms;
	int news;
} fzn_person_picture_t;

typedef struct fzn_person_pictures {
	const fzn_persist_ops_t *store;
	const fzn_hash_ops_t *hash;
	/* 0 for people's, or FZN_PERSIST_GROUP_PICTURE: the store's slot. */
	fzn_persist_slot_t slot;
	fzn_person_picture_t *row;
	size_t n, cap;
	/* Rows that would not read, or had no room. */
	size_t unread;
	int loaded;
} fzn_person_pictures_t;

typedef enum fzn_person_picture_err {
	FZN_PERSON_PICTURE_OK = 0,    /* kept, and another than before */
	FZN_PERSON_PICTURE_SAME = 1,  /* the picture held, its word brought up to date */
	FZN_PERSON_PICTURE_OLDER = 2, /* an older word than the one held: left */
	FZN_PERSON_PICTURE_MALFORMED = -1,
	FZN_PERSON_PICTURE_REFUSED = -2, /* too long, no picture, or not the bytes of its hash */
	FZN_PERSON_PICTURE_BACKEND = -3,
	FZN_PERSON_PICTURE_MEMORY = -4
} fzn_person_picture_err_t;

/* THE ROW OF `key`, NULL for none. Good until the next call that adds or
 * removes one. */
fzn_person_picture_t *fzn_person_picture_of(fzn_person_pictures_t *t, const uint8_t key[FZN_PUBKEY_LEN]);

/* A ROW FOR `key` IN MEMORY ALONE, saying nothing yet, where there is none:
 * somebody never asked. NULL for no memory. */
fzn_person_picture_t *fzn_person_picture_seat(fzn_person_pictures_t *t, const uint8_t key[FZN_PUBKEY_LEN]);

/* WHICH OF TWO WORDS STANDS: above 0 the first, below 0 the second, 0 for one word. */
int fzn_person_picture_cmp(uint64_t a_at, const uint8_t a_hash[32], uint64_t b_at, const uint8_t b_hash[32]);

/* WHETHER `hash` IS NONE'S, all zeros. */
int fzn_person_picture_none(const uint8_t hash[32]);

/* WHETHER `bytes` BEGIN as a JPEG or a PNG. */
int fzn_person_picture_known(const uint8_t *bytes, size_t len);

/* WHY `bytes` MAY NOT BE THIS PERSON'S PICTURE, NULL where they may: a JPEG or
 * a PNG of at most FZN_PERSON_PICTURE_MAX, whole, with nothing after it and
 * nothing in it but what draws it -- no EXIF, no words, no profile -- since a
 * photograph says where it was taken. */
const char *fzn_person_picture_refused(const uint8_t *bytes, size_t len);

/* `key`'S PICTURE IS THE WORD `at` AND `hash`, its bytes given, or none where the
 * hash is zeros or is the one held already. An older word than a contact's
 * held is left until it was said FZN_PERSON_PICTURE_OLDER_TIMES running; this
 * person's own is whatever the caller says. */
fzn_person_picture_err_t fzn_person_picture_keep(fzn_person_pictures_t *t, const uint8_t key[FZN_PUBKEY_LEN], uint64_t at,
                                                 const uint8_t hash[32], const uint8_t *bytes, size_t len);

/* THE BYTES OF `key`'S, checked against the hash as they are read. 1 with them in
 * `out`; 0 for none, or none that are what they were. */
int fzn_person_picture_bytes(fzn_person_pictures_t *t, const uint8_t key[FZN_PUBKEY_LEN], uint8_t *out, size_t cap, size_t *len);

/* NOBODY'S ANY MORE: 1 where a row went, 0 where there was none, -1 where the
 * store would not. */
int fzn_person_picture_forget(fzn_person_pictures_t *t, const uint8_t key[FZN_PUBKEY_LEN]);

void fzn_person_pictures_free(fzn_person_pictures_t *t);

/* ---- the messages -------------------------------------------------------- */

typedef enum fzn_person_picture_state {
	FZN_PERSON_PICTURE_SAYS_NONE = 0,  /* they have none */
	FZN_PERSON_PICTURE_SAYS_SAME = 1,  /* the one the asker holds */
	FZN_PERSON_PICTURE_SAYS_HERE = 2,  /* the bytes, with it */
	FZN_PERSON_PICTURE_SAYS_LATER = 3  /* one whose bytes have not come to the host asked */
} fzn_person_picture_state_t;

typedef struct fzn_person_picture_said {
	fzn_person_picture_state_t state;
	uint64_t at;
	const uint8_t *hash;  /* these two into the message */
	const uint8_t *bytes;
	size_t len;
} fzn_person_picture_said_t;

/* Each writes into `out` and answers the length, 0 where it would not fit or
 * is not one. */
size_t fzn_person_picture_ask(const uint8_t have[32], uint8_t *out, size_t cap);
size_t fzn_person_picture_answer(const fzn_person_picture_said_t *said, uint8_t *out, size_t cap);
size_t fzn_person_picture_news(uint64_t at, const uint8_t hash[32], uint8_t *out, size_t cap);

/* Each 1 where the message is one, whole and in agreement with itself. */
int fzn_person_picture_ask_read(const uint8_t *msg, size_t len, const uint8_t **have);
int fzn_person_picture_answer_read(const uint8_t *msg, size_t len, fzn_person_picture_said_t *said);
int fzn_person_picture_news_read(const uint8_t *msg, size_t len, uint64_t *at, const uint8_t **hash);

/* A GROUP'S PICTURE of HASH asked of a member's host, and its bytes answered
 * (`node/group_act_record.situ`): each as those above. */
#define FZN_GROUP_PICTURE_ASK_LEN 66u
size_t fzn_group_picture_ask(const uint8_t group[32], const uint8_t hash[32], uint8_t *out, size_t cap);
int fzn_group_picture_ask_read(const uint8_t *msg, size_t len, const uint8_t **group, const uint8_t **hash);
size_t fzn_group_picture_answer(const uint8_t hash[32], const uint8_t *bytes, size_t bytes_len, uint8_t *out, size_t cap);
int fzn_group_picture_answer_read(const uint8_t *msg, size_t len, const uint8_t **hash, const uint8_t **bytes, size_t *bytes_len);

/* THE GROUPS WHOSE PICTURE IS NOT HERE, and of whose host each is asked next: one at a time,
 * none twice until every one there has been asked, and then again after a wait. `now` is
 * any clock that only goes forward, in milliseconds. */
typedef struct fzn_group_picture_want {
	uint8_t id[32], hash[FZN_PERSON_PICTURE_HASH_LEN];
	uint8_t (*vain)[FZN_PUBKEY_LEN]; /* the hosts that had it not, or said nothing, those back since first */
	size_t n_vain, n_back, vain_cap;
	unsigned rounds, dry; /* rounds brought forward; times nobody was left to ask */
	int asked;	      /* somebody, since the last round began */
	uint64_t next_ms, asked_until_ms, round_ms;
	int back; /* a host was heard again since: a round though they wait */
	uint64_t back_ms;
} fzn_group_picture_want_t;

typedef struct fzn_group_picture_wants {
	fzn_group_picture_want_t *row;
	size_t n, cap;
} fzn_group_picture_wants_t;

/* Group `id`'s picture of `hash` wanted: 1 newly, 0 as before, -1 without memory. */
int fzn_group_picture_want(fzn_group_picture_wants_t *t, const uint8_t id[32], const uint8_t hash[32], uint64_t now);
const fzn_group_picture_want_t *fzn_group_picture_wanted(const fzn_group_picture_wants_t *t, const uint8_t id[32]);
void fzn_group_picture_want_drop(fzn_group_picture_wants_t *t, const uint8_t id[32]);
/* THE HASH TO ASK `host` FOR NOW, which is then being asked; NULL for nothing. */
const uint8_t *fzn_group_picture_want_ask(fzn_group_picture_wants_t *t, const uint8_t id[32], const uint8_t host[FZN_PUBKEY_LEN],
                                          uint64_t now);
/* `host` ASKED IN VAIN: it has it not, or did not answer. */
void fzn_group_picture_want_vain(fzn_group_picture_wants_t *t, const uint8_t id[32], const uint8_t host[FZN_PUBKEY_LEN]);
/* A ROUND BEGINS. */
void fzn_group_picture_wants_round(fzn_group_picture_wants_t *t, uint64_t now);
/* WHETHER A ROUND IS TO BEGIN for one of them, before its time. */
int fzn_group_picture_wants_due(fzn_group_picture_wants_t *t, uint64_t now);
/* `host` IS BACK and may have one: it is asked at a round of its own, though the others wait, and those
 * are not asked again for it. The waits grow on from where they were. How many were waiting. */
size_t fzn_group_picture_wants_again(fzn_group_picture_wants_t *t, const uint8_t host[FZN_PUBKEY_LEN], uint64_t now);

#endif /* FZN_NODE_PERSON_PICTURE_H */
