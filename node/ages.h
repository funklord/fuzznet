/*
 * FUZZNETS OF DIFFERENT AGES, sec 1759. Two people update on different days,
 * and one person's phone and laptop do. Where a frame's layout, its keys or
 * the unit of its time has changed between them, nothing either sends opens
 * at the other, and both saw a host that does not answer.
 *
 * A FRAME'S FIRST BYTE IS ITS GENERATION, FZN_WIRE_GENERATION
 * (`wire/seal.h`), raised by whatever change stops two builds from talking. A
 * command, a setting or an object one side lacks is no such change: it is
 * answered `unsupported`.
 *
 * A HOST ANSWERS A FRAME OF ANOTHER GENERATION with a notice
 * (`node/age_wire.situ`), smaller than what it answers: which generation it
 * speaks, and the frame's first bytes. The asker finds the host it asked by
 * those, so a stranger who did not see the frame cannot say anything of it.
 *
 * WHAT A NOTICE MAY DO IS BE SHOWN. It is signed by nobody -- the two share no
 * format to sign in -- so nothing is decided by it.
 *
 *     list version [FROM]   ->   ok SPEAKS TOTAL FROM KEY,SPEAKS,AT ...
 *
 * this host's own generation, then each host heard to speak another: its key,
 * its generation, 0 for one from before frames told theirs (its times were in
 * seconds), and when last, in seconds. A row goes when that host answers, or
 * when not seen for FZN_NODE_CLOCKS_KEEP_S. The node's own user's alone.
 */
#ifndef FZN_NODE_AGES_H
#define FZN_NODE_AGES_H

#include <stddef.h>
#include <stdint.h>

#include "../chain/authz.h"
#include "../chain/chain.h"
#include "../local/vocabulary.h"
#include "../wire/seal.h"

#define FZN_AGE_MARK 0xF9u
#define FZN_AGE_HEAD_LEN 16u
#define FZN_AGE_NOTICE_LEN 19u
/* Questions remembered, to know an answer by: a round's, and then some. */
#define FZN_AGE_ASKED_MAX 64u

/* THE NOTICE that answers `frame`, into `out`: its length, or 0 where none is
 * owed -- one of this generation, a mark that is no frame's, or one no longer
 * than the notice. */
size_t fzn_age_notice(const uint8_t *frame, size_t len, uint8_t out[FZN_AGE_NOTICE_LEN]);

typedef struct fzn_node_age {
	uint8_t peer[FZN_PUBKEY_LEN];
	uint8_t speaks;
	uint64_t at; /* when last, seconds */
} fzn_node_age_t;

typedef struct fzn_node_ages {
	fzn_node_age_t *rows; /* the caller's */
	size_t used, cap;
	struct {
		uint8_t head[FZN_AGE_HEAD_LEN];
		uint8_t host[FZN_PUBKEY_LEN];
		int live;
	} asked[FZN_AGE_ASKED_MAX];
	size_t asked_next;
} fzn_node_ages_t;

/* Move `a` onto `rows`, `cap` of them, keeping what it holds: 0 when they are
 * too few. */
int fzn_node_ages_use(fzn_node_ages_t *a, fzn_node_age_t *rows, size_t cap);

/* `frame` WENT TO `host`, remembered to know an answer by. */
void fzn_node_ages_asked(fzn_node_ages_t *a, const uint8_t host[FZN_PUBKEY_LEN], const uint8_t *frame,
                         size_t len);

/* WHOSE ANSWER `notice` IS, into `host` and `speaks`: 1, or 0 for one to
 * nothing asked here, or that says this host's own generation. */
int fzn_node_ages_read(const fzn_node_ages_t *a, const uint8_t *notice, size_t len,
                       uint8_t host[FZN_PUBKEY_LEN], uint8_t *speaks);

typedef enum fzn_node_ages_err {
	FZN_NODE_AGES_OK = 0,    /* known, and seen again */
	FZN_NODE_AGES_NEW = 1,   /* a host new here, or of another generation than it was */
	FZN_NODE_AGES_ROOM = -1, /* give it more rows and note it again */
	FZN_NODE_AGES_MALFORMED = -2
} fzn_node_ages_err_t;

/* `host` SPEAKS `speaks`, seen at `now`. */
fzn_node_ages_err_t fzn_node_ages_note(fzn_node_ages_t *a, const uint8_t host[FZN_PUBKEY_LEN],
                                       uint8_t speaks, uint64_t now);

/* `host` ANSWERED, so it speaks this one: 1 when a row went. */
int fzn_node_ages_answered(fzn_node_ages_t *a, const uint8_t host[FZN_PUBKEY_LEN]);

/* `list version`, its length; 0 for any other request. */
size_t fzn_node_ages_local(fzn_node_ages_t *a, fzn_origin_t origin, const fzn_request_t *request,
                           uint64_t now, char *reply, size_t cap);

/*
 * HOSTS THAT TALK, AND THAT SOME THINGS DO NOT GET THROUGH TO, sec 2167. A
 * break smaller than a generation is counted by FZN_WIRE_LEVEL (`wire/level.h`).
 * A host of this user's own says its level as a host setting; a contact's is
 * asked it, LEVEL ASK (`node/contact_devices.h`), where this host talks with it
 * anyway: once a start, and once a day after. What a host said is held here, in
 * memory, beside when it was asked.
 *
 *     list version part [FROM]   ->   ok LEVEL TOTAL FROM KEY,LEVEL,AT,WHOSE ...
 *
 * this host's level, then each host heard within FZN_NODE_LEVELS_KEEP_S whose
 * level is another: its key, its level, 0 for one that says none, when last
 * heard, in seconds, and the root of the contact it is of, `-` for a device of
 * this user's own. NOT among `list version`'s rows: a reader of those says that
 * nothing gets through, and here all but a few things do.
 */
#define FZN_NODE_LEVELS_ASK_S 86400u
/* One that was asked and has not answered is asked again after this. */
#define FZN_NODE_LEVELS_AGAIN_S 600u
#define FZN_NODE_LEVELS_KEEP_S (2u * 86400u)

typedef struct fzn_node_level {
	uint8_t host[FZN_PUBKEY_LEN];
	uint8_t level;
	uint8_t known;  /* it said, or its refusal did */
	uint64_t at;    /* when it said, seconds */
	uint64_t asked; /* when it was last asked, or said it unasked */
} fzn_node_level_t;

typedef struct fzn_node_levels {
	fzn_node_level_t *rows; /* the caller's, grown by it before a note */
	size_t used, cap;
} fzn_node_levels_t;

/* WHETHER `host` IS TO BE ASKED at `now`: never asked since this host started, or
 * a day ago, or unanswered for ten minutes. */
int fzn_node_levels_due(const fzn_node_levels_t *l, const uint8_t host[FZN_PUBKEY_LEN], uint64_t now);

/* `host` WAS ASKED at `now`: 0 with no room for it, and then it is not to be asked. */
int fzn_node_levels_asked(fzn_node_levels_t *l, const uint8_t host[FZN_PUBKEY_LEN], uint64_t now);

/* `host` IS AT `level`, said at `now`. NEW where that is not what was held of it, or
 * nothing was; ROOM, MALFORMED as an age's. A row not renewed for
 * FZN_NODE_LEVELS_KEEP_S goes. */
fzn_node_ages_err_t fzn_node_levels_note(fzn_node_levels_t *l, const uint8_t host[FZN_PUBKEY_LEN], uint8_t level,
                                         uint64_t now);

/* What `host` said, or NULL. */
const fzn_node_level_t *fzn_node_levels_of(const fzn_node_levels_t *l, const uint8_t host[FZN_PUBKEY_LEN]);

/* THE LEVEL a host is at: `setting`, `len` bytes, its `host/wire-level` where it has set one, else
 * what it said when asked, `row`; -1 where neither says. A host with no such setting is NOT
 * taken as an old one for that: the setting may only not have come yet. */
int fzn_node_level_is(const uint8_t *setting, size_t len, const fzn_node_level_t *row);

/* ONE LISTED: `whose` all zero for a device of this user's own. */
typedef struct fzn_node_apart {
	uint8_t host[FZN_PUBKEY_LEN], whose[FZN_PUBKEY_LEN];
	uint8_t level;
	uint64_t at;
} fzn_node_apart_t;

/* WHETHER `request` IS `list version part`, so its rows are worth making; then its
 * answer from `rows`, its length; 0 for any other request. */
int fzn_node_levels_asks(const fzn_request_t *request);
size_t fzn_node_levels_local(const fzn_node_apart_t *rows, size_t n, uint8_t mine, fzn_origin_t origin,
                             const fzn_request_t *request, char *reply, size_t cap);

#endif /* FZN_NODE_AGES_H */
