/*
 * A GROUP'S LINES AS A HOST HOLDS THEM, project.md sec 629: step 5c on sec
 * 628's sealed lines.
 *
 * EACH SEALING HOST'S LINES IN A GROUP ARE A LOG of their own, numbered
 * from 1 in the order it sealed them. Every member's host keeps every
 * line it is given, sealed as it travelled, so it can pass them on: a
 * line reaches a member's host through any host that shares the group
 * with both, as the group's acts do (sec 626), and no two members need to
 * be each other's contacts.
 *
 * HELD CONTIGUOUSLY: a host's line `n` is taken only after `n - 1`, so
 * what a host holds of another's is one number, its HEAD, and a sync asks
 * for what lies past each head. A head also says how far the lines held
 * have been FILED into `messages/` here -- opened under their epoch's
 * secret, admitted and written -- since a line may arrive before the
 * secret it was sealed under.
 *
 * FILED UNDER AN ID OF ITS OWN: the hash of the sealing host and the
 * line's id, so two members choosing one id never collide in the group's
 * conversation; and that id's SENDER kept beside it, the member's root,
 * which `messages/` has no field for.
 *
 * Kept in FZN_PERSIST_GROUP_LINE (a line), FZN_PERSIST_GROUP_LINE_HEAD (a
 * head), FZN_PERSIST_GROUP_LINE_SENDER (a filed id's sender, and an id
 * a line goes by though it is filed under another) and
 * FZN_PERSIST_GROUP_LINE_WATER (a member's high water, how far it holds this
 * host's own lines as this host does, and a host's word of its last), none of
 * them core:
 * a line lost is fetched again from any member's host.
 */
#ifndef FZN_NODE_GROUP_LINES_H
#define FZN_NODE_GROUP_LINES_H

#include <stddef.h>
#include <stdint.h>

#include "group_line.h"

typedef enum fzn_group_lines_err {
	FZN_GROUP_LINES_OK = 0,
	FZN_GROUP_LINES_ERR_MALFORMED = -1, /* a null, or a field out of range */
	FZN_GROUP_LINES_ERR_HELD = -2,      /* that line is already held */
	FZN_GROUP_LINES_ERR_GAP = -3,       /* the line before it is not held yet */
	FZN_GROUP_LINES_ERR_ABSENT = -4,    /* no such line or head */
	FZN_GROUP_LINES_ERR_BACKEND = -5,   /* the store refused, or cannot list */
	FZN_GROUP_LINES_ERR_UNSAID = -6     /* a place its host has not said it came to */
} fzn_group_lines_err_t;

const char *fzn_group_lines_err_str(fzn_group_lines_err_t err);

typedef struct fzn_group_lines {
	const fzn_persist_ops_t *store;
	const fzn_hash_ops_t *hash;
} fzn_group_lines_t;

/* WHAT IS HELD of `host`'s lines in `group`: the last line `have`, and the
 * last filed here `filed`. */
typedef struct fzn_group_line_head {
	uint8_t group[FZN_GROUP_ID_LEN];
	uint8_t host[FZN_PUBKEY_LEN];
	uint32_t have;
	uint32_t filed;
	/* THE LAST LINE TRIMMED, sec 664: lines 1 to `base` are gone here, and
	 * a line is served and filed from `base` + 1. 0 for none. */
	uint32_t base;
} fzn_group_line_head_t;

/* `host`'s head in `group`; one of nothing held when there is none. */
fzn_group_lines_err_t fzn_group_lines_head(const fzn_group_lines_t *l,
                                           const uint8_t group[FZN_GROUP_ID_LEN],
                                           const uint8_t host[FZN_PUBKEY_LEN],
                                           fzn_group_line_head_t *out);

/* Every head held for `group`, `cap` of them. */
fzn_group_lines_err_t fzn_group_lines_heads(const fzn_group_lines_t *l,
                                            const uint8_t group[FZN_GROUP_ID_LEN],
                                            fzn_group_line_head_t *out, size_t cap,
                                            size_t *count);

/* TAKE line `n` of its sealing host's, in `bytes` (a sealed line, whose
 * head names the group and the host): HELD when it is, GAP when line
 * `n - 1` is not. Nothing is opened. */
fzn_group_lines_err_t fzn_group_lines_put(const fzn_group_lines_t *l, uint32_t n,
                                          const uint8_t *bytes, size_t len);

/* Line `n` of `host`'s in `group`, sealed, into `out`. */
fzn_group_lines_err_t fzn_group_lines_get(const fzn_group_lines_t *l,
                                          const uint8_t group[FZN_GROUP_ID_LEN],
                                          const uint8_t host[FZN_PUBKEY_LEN], uint32_t n,
                                          uint8_t *out, size_t cap, size_t *len);

/* TRIM `host`'s lines in `group` up to `upto`, sec 664: each removed, and
 * the head's base, have and filed moved past them -- what a retention rule
 * that trimmed their month here asks, or what a sender's own trim means
 * for its lines here. `*removed` (may be NULL) counts lines removed. */
fzn_group_lines_err_t fzn_group_lines_trim(const fzn_group_lines_t *l,
                                           const uint8_t group[FZN_GROUP_ID_LEN],
                                           const uint8_t host[FZN_PUBKEY_LEN], uint32_t upto,
                                           size_t *removed);

/* HOW FAR A TRIM MAY GO in `head`'s lines, sec 2420: to the last line from the base on that
 * `gone` says may go by when it was written, 1, with none kept, 0, before it. ONE STAMPED AHEAD,
 * -1, by a clock that was wrong, keeps none of those after it: it goes with them. */
uint32_t fzn_group_lines_gone_to(const fzn_group_lines_t *l, const fzn_group_line_head_t *head,
                                 int (*gone)(void *ctx, uint64_t stime), void *ctx);

/* THE LINES OF `host`'s FROM `n` ON LET GO, sec 2420, `*dropped` of them, to be asked for
 * again: one there that the group knows nothing of may have been numbered for the host by
 * somebody else, and the host's own comes in its place. */
fzn_group_lines_err_t fzn_group_lines_ask_again(const fzn_group_lines_t *l, const uint8_t group[FZN_GROUP_ID_LEN],
                                                const uint8_t host[FZN_PUBKEY_LEN], uint32_t n, size_t *dropped);

/* PUT the line at `n`, taking the lines before it as trimmed at their
 * sender when it starts past this head -- for the first line of a host an
 * answer gives, which starts past what was asked only when the sender
 * trimmed (sec 664). HELD as `fzn_group_lines_put`. */
fzn_group_lines_err_t fzn_group_lines_put_from(const fzn_group_lines_t *l, uint32_t n,
                                               const uint8_t *bytes, size_t len);

/* HOW FAR A HOST SAID IT HAS NUMBERED, sec 2203 (`fzn_group_last_t`): the furthest it
 * signed of those seen here, as bytes to pass on, `bytes` NULL for whoever wants only
 * `*out`. ABSENT where it has said nothing here, as a host of an older build never does. */
fzn_group_lines_err_t fzn_group_lines_last(const fzn_group_lines_t *l, const uint8_t group[FZN_GROUP_ID_LEN],
                                           const uint8_t host[FZN_PUBKEY_LEN], uint8_t bytes[FZN_GROUP_LAST_LEN],
                                           fzn_group_last_t *out);

/* ONE OF THEM TAKEN, kept where it goes further than the one kept; MALFORMED where its
 * host did not sign it. AND LINES HELD PAST IT, of another host's than `self`, that the
 * host had not numbered when it said so -- written before that, by their own stamp, or
 * reached by passing the last of its lines over -- were claimed for it by somebody: they
 * are let go, `*dropped` of them, and asked for again from there, or from the first where
 * nothing below was held. A line's text filed already stays filed, and is once, by its id. */
fzn_group_lines_err_t fzn_group_lines_last_take(const fzn_group_lines_t *l, const uint8_t *bytes, size_t len,
                                                const fzn_sign_ops_t *sign, const uint8_t self[FZN_PUBKEY_LEN],
                                                size_t *dropped);

/* PLACES BELIEVED OF A HOST THAT SAID NOTHING: more lines than one writes in a group, and
 * few enough that numbers are left once it says how many there are. */
#define FZN_GROUP_LINES_UNSAID_MAX (1u << 20)
/* How far past what its host said lines are taken one by one, from a host of an older
 * build, which has them and not the newer word. */
#define FZN_GROUP_LINES_PAST_MAX 4096u

/* LINE `n` FROM A HOST THAT ANSWERED, sec 2203: `first` for the first of its sealing
 * host's in the answer, which may start past this head (`fzn_group_lines_put_from`), and
 * `by_writer` where the host that answered sealed it, whose word on its own lines is
 * good. From any other a place past the last held is taken no further than the line's
 * host said it has numbered: else UNSAID, and nothing changes. */
fzn_group_lines_err_t fzn_group_lines_given(const fzn_group_lines_t *l, uint32_t n, const uint8_t *bytes, size_t len,
                                            int first, int by_writer);

/* A MEMBER'S HIGH WATER, sec 911: how much of this host's lines in `group`
 * `host` last said it holds, and when that last changed, ms. Its sync names
 * its heads, so this costs no byte on the wire. It is that host's word, and
 * a floor: a host that takes these lines through another member says nothing
 * here until it next asks this one. */
typedef struct fzn_group_line_water {
	uint32_t have;
	uint64_t at;
} fzn_group_line_water_t;

/* WHAT A MEMBER'S HOST WAS FOUND TO HOLD of this host's own lines as this host
 * holds them, sec 2201: the same up to `agreed`, as found in the run of the
 * daemon named `run`, a number it draws at its start. A host put back from an
 * older copy numbers lines where the others hold some of its already, so in
 * each run it asks each of them once, from here, for its own. ABSENT for one
 * never asked. */
typedef struct fzn_group_line_checked {
	uint32_t agreed;
	uint64_t run;
} fzn_group_line_checked_t;

fzn_group_lines_err_t fzn_group_lines_checked(const fzn_group_lines_t *l, const uint8_t group[FZN_GROUP_ID_LEN],
                                              const uint8_t host[FZN_PUBKEY_LEN], fzn_group_line_checked_t *out);
fzn_group_lines_err_t fzn_group_lines_checked_keep(const fzn_group_lines_t *l, const uint8_t group[FZN_GROUP_ID_LEN],
                                                   const uint8_t host[FZN_PUBKEY_LEN], uint32_t agreed, uint64_t run);

/* A LINE OF THIS HOST'S OWN a member's host holds, at the place it holds it. */
typedef struct fzn_group_line_given {
	uint32_t n;
	const uint8_t *bytes;
	size_t len;
	int contested, held; /* scratch of `fzn_group_lines_own_back` */
} fzn_group_line_given_t;

/* THIS HOST'S OWN LINES as a member's host holds them, `count` in `given` by
 * rising place, put beside what this host holds, sec 2201:
 *
 *   - past its last, taken: it was put back from an older copy, and goes on
 *     after them. No further than it once signed that it had come (sec 2203), or
 *     FZN_GROUP_LINES_UNSAID_MAX: more, and a member could use its numbers up.
 *     Past a gap, which lets go of all below it, none that it holds already: a
 *     member that says one is further on than it is would take the rest (sec 2268);
 *   - at a place where it holds another line, one it numbered since: the
 *     member's takes the place, as others hold it there too, and this host's
 *     is put again after its last. At a place up to `served`, which this host
 *     may have handed to somebody, the member's is put again as well, for
 *     whoever took this host's there;
 *   - the same line at one place, by its id, or the member's held further on
 *     already: nothing.
 *
 * A line is put again AS IT WAS SEALED: its place is no part of what is
 * sealed, so nothing is sealed anew and no nonce is drawn. A reader files a
 * line once, by its id. `*taken` counts lines past the last, `*again` those put
 * again. A stop in the midst leaves a line twice, never lost. */
fzn_group_lines_err_t fzn_group_lines_own_back(const fzn_group_lines_t *l, const uint8_t group[FZN_GROUP_ID_LEN],
                                               const uint8_t self[FZN_PUBKEY_LEN], fzn_group_line_given_t *given,
                                               size_t count, uint32_t served, size_t *taken, size_t *again);

/* A SYNC IN PAGES, sec 1604. A sync names the heads its asker holds, each a
 * host's key and a 4-byte place, sorted by key, at most
 * FZN_GROUP_LINES_PAGE_MAX at a time, with the range of keys the page
 * stands for: from `lo` up to but not including `hi`, or to the end of the
 * keys when `end` is set. A host in the range the page does not name is one
 * the asker holds nothing of, and is answered from its first line; a host
 * outside it is another page's. So an asker holding thousands of hosts'
 * lines names every one, a page a step, and is sent nothing it holds. A
 * sync named 24 heads and no range, and every host past them was answered
 * from its first line each round, filling the answer with lines the asker
 * held. */
#define FZN_GROUP_LINES_PAGE_MAX 255u
#define FZN_GROUP_LINES_NAMED_LEN (FZN_PUBKEY_LEN + 4u)
#define FZN_GROUP_LINES_RANGE_LEN (2u * FZN_PUBKEY_LEN + 1u)

typedef struct fzn_group_lines_range {
	uint8_t lo[FZN_PUBKEY_LEN];
	uint8_t hi[FZN_PUBKEY_LEN];
	uint8_t end;
} fzn_group_lines_range_t;

/* `heads` sorted by host key, as a page needs them. */
void fzn_group_lines_sort(fzn_group_line_head_t *heads, size_t n);

/* PAGE `page` of `n` sorted heads, `per_page` a page (1 to
 * FZN_GROUP_LINES_PAGE_MAX): how many it names, from `*first`, and the
 * range it stands for. Page 0 begins at the lowest key and the last page
 * runs to the end, so the pages cover every key between them; with no
 * heads, page 0 names none and stands for every key. A page past the last
 * names none, its range empty. */
size_t fzn_group_lines_page(const fzn_group_line_head_t *heads, size_t n, size_t per_page,
                            size_t page, size_t *first, fzn_group_lines_range_t *range);

/* Whether `host` lies in `range`. */
int fzn_group_lines_in_range(const fzn_group_lines_range_t *range,
                             const uint8_t host[FZN_PUBKEY_LEN]);

/* WHETHER A PAGE'S `entries` named heads at `named` are as a sync must
 * send them: strictly ascending, and each in `range`. */
int fzn_group_lines_named_ok(const uint8_t *named, size_t entries,
                             const fzn_group_lines_range_t *range);

/* `host`'s place in a page's named heads, found by halving: 1 with `*have`,
 * 0 when the page does not name it. */
int fzn_group_lines_named(const uint8_t *named, size_t entries,
                          const uint8_t host[FZN_PUBKEY_LEN], uint32_t *have);

/* WHAT A SYNC'S PAGE SAYS of `self`'s lines: 1 with `*have` when `self`
 * lies in its range -- the place it names, or 0 when it names none -- and
 * 0 when `self` is another page's, which says nothing. */
int fzn_group_lines_water_said(const uint8_t *named, size_t entries,
                               const fzn_group_lines_range_t *range,
                               const uint8_t self[FZN_PUBKEY_LEN], uint32_t *have);

/* `host` SAID `have`, at `at`: written only when that differs from what it
 * last said, so a quiet group's rounds write nothing. Its latest word
 * stands, higher or lower: a host restored from an old copy holds less. */
fzn_group_lines_err_t fzn_group_lines_water_keep(const fzn_group_lines_t *l,
                                                 const uint8_t group[FZN_GROUP_ID_LEN],
                                                 const uint8_t host[FZN_PUBKEY_LEN],
                                                 uint32_t have, uint64_t at);

/* What `host` last said; ABSENT when it has said nothing here. */
fzn_group_lines_err_t fzn_group_lines_water(const fzn_group_lines_t *l,
                                            const uint8_t group[FZN_GROUP_ID_LEN],
                                            const uint8_t host[FZN_PUBKEY_LEN],
                                            fzn_group_line_water_t *out);

/* What `host` said, forgotten, its group gone from here. */
void fzn_group_lines_water_forget(const fzn_group_lines_t *l,
                                  const uint8_t group[FZN_GROUP_ID_LEN],
                                  const uint8_t host[FZN_PUBKEY_LEN]);

/* `host`'s lines in `group` filed here up to `filed`. */
fzn_group_lines_err_t fzn_group_lines_filed(const fzn_group_lines_t *l,
                                            const uint8_t group[FZN_GROUP_ID_LEN],
                                            const uint8_t host[FZN_PUBKEY_LEN], uint32_t filed);

/* LINE `id` OF `host`'s ISSUED AGAIN after slot `from`, up to `have`: a
 * later line by that id that opens under `secret`. Nonzero when there is
 * one -- a reader then passes the copy it cannot open over, sec 1525. */
int fzn_group_lines_issued_again(const fzn_group_lines_t *l, const uint8_t group[FZN_GROUP_ID_LEN],
                                 const uint8_t host[FZN_PUBKEY_LEN], uint32_t from, uint32_t have,
                                 const uint8_t id[FZN_GROUP_LINE_ID_LEN],
                                 const uint8_t secret[FZN_GROUP_SECRET_LEN], const fzn_aead_ops_t *aead);

/* `host`'s LINES OF `epoch` SEALED UNDER `lost`, ISSUED AGAIN under
 * `committed`, sec 1520: a lost fork's secret opens them for nobody but
 * their writer. Each held from the base up that opens under `lost` and
 * not under `committed`, and is not issued again already -- its id in a
 * later line that opens under `committed` -- is sealed under `committed`
 * and put after `host`'s newest, filed. `*issued` counts them. OK when
 * every such line is issued again; an error when one could not be, the
 * rest left for another call. */
fzn_group_lines_err_t fzn_group_lines_reissue(const fzn_group_lines_t *l, const uint8_t group[FZN_GROUP_ID_LEN],
                                              const uint8_t host[FZN_PUBKEY_LEN], uint32_t epoch,
                                              const uint8_t lost[FZN_GROUP_SECRET_LEN],
                                              const uint8_t committed[FZN_GROUP_SECRET_LEN],
                                              const fzn_aead_ops_t *aead, const fzn_random_ops_t *rng,
                                              size_t *issued);

/* THE ID a line is filed under in the group's conversation. */
int fzn_group_lines_filed_id(const fzn_hash_ops_t *hash, const uint8_t host[FZN_PUBKEY_LEN],
                             const uint8_t id[FZN_GROUP_LINE_ID_LEN],
                             uint8_t out[FZN_GROUP_LINE_ID_LEN]);

/* THE SENDER of the line filed under `filed_id` in `group`: kept with
 * `fzn_group_lines_sender_keep`, read with `fzn_group_lines_sender`. */
fzn_group_lines_err_t fzn_group_lines_sender_keep(const fzn_group_lines_t *l,
                                                  const uint8_t group[FZN_GROUP_ID_LEN],
                                                  const uint8_t filed_id[FZN_GROUP_LINE_ID_LEN],
                                                  const uint8_t sender[FZN_PUBKEY_LEN]);
fzn_group_lines_err_t fzn_group_lines_sender(const fzn_group_lines_t *l,
                                             const uint8_t group[FZN_GROUP_ID_LEN],
                                             const uint8_t filed_id[FZN_GROUP_LINE_ID_LEN],
                                             uint8_t sender[FZN_PUBKEY_LEN]);

/* A LINE TWO HOSTS OF ITS WRITER'S SENT, sec 2186, is filed once, under the first to come: the
 * id the other would have had is kept with `_same_keep`, and `_same` answers it with the one
 * the line is filed under, or ERR_ABSENT. What is said later of either is said of that. */
fzn_group_lines_err_t fzn_group_lines_same_keep(const fzn_group_lines_t *l, const uint8_t group[FZN_GROUP_ID_LEN],
                                                const uint8_t other[FZN_GROUP_LINE_ID_LEN],
                                                const uint8_t filed_id[FZN_GROUP_LINE_ID_LEN]);
fzn_group_lines_err_t fzn_group_lines_same(const fzn_group_lines_t *l, const uint8_t group[FZN_GROUP_ID_LEN],
                                           const uint8_t other[FZN_GROUP_LINE_ID_LEN],
                                           uint8_t filed_id[FZN_GROUP_LINE_ID_LEN]);

#endif /* FZN_NODE_GROUP_LINES_H */
