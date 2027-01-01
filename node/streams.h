/*
 * APP STREAMS, project.md sec 632: step 6c of sec 608, fuzzypickles'
 * location frames (their 0x25/0x26) as the first consumer of a general
 * shape -- an opaque, named stream each host writes, read by its user's own
 * hosts and by whoever it grants.
 *
 * A STREAM is a name the application chooses, `location` say, and each
 * host's records in it, numbered from 1. A record is OPAQUE: fuzznet never
 * learns what its bytes mean, the fix's encoding staying the application's
 * (sec 608's C list).
 *
 * RENDITIONS, NOT A TRANSFORM. fuzzypickles degrades a fix per contact --
 * exact, about 1 km, about 10 km -- when it answers. A daemon cannot call an
 * application's function, so the application writes each record AT EVERY
 * LEVEL it offers, level 0 the most exact, and a grant names the level a
 * recipient is given: the same choice, made where the encoding lives.
 *
 * WHO READS: this user's own hosts every level; a contact or a group's
 * members only as granted -- `grant stream NAME WHO LEVEL`, default deny --
 * and the coarsest rendition the record has when it has fewer levels than
 * the grant names. A host answers ONLY ABOUT ITS OWN STREAM, never another
 * host's it holds, fuzzypickles' rule: a contact may ask where you are, not
 * where your other contacts are.
 *
 * NOT SIGNED, and so not the journal: a record a contact holds is no proof
 * of where anybody was, as fuzzypickles' fixes never were. Carried in the
 * session that asked for it.
 *
 * BOUNDED: the newest FZN_STREAM_KEEP records of each (stream, host) are
 * kept, a ring, the oldest overwritten -- fuzzypickles' 1024 fixes, about
 * eight hours at thirty seconds.
 */
#ifndef FZN_NODE_STREAMS_H
#define FZN_NODE_STREAMS_H

#include <stddef.h>
#include <stdint.h>

#include "../chain/authz.h" /* fzn_origin_t */
#include "../persist/persist.h"
#include "../session/commitment.h" /* fzn_hash_ops_t */

#define FZN_STREAM_NAME_MAX 32u
#define FZN_STREAM_LEVELS_MAX 4u
#define FZN_STREAM_RENDITION_MAX 64u
#define FZN_STREAM_KEEP 1024u

typedef enum fzn_streams_err {
	FZN_STREAMS_OK = 0,
	FZN_STREAMS_ERR_MALFORMED = -1, /* a null, a name or record out of range */
	FZN_STREAMS_ERR_ABSENT = -2,    /* no such record or grant */
	FZN_STREAMS_ERR_DENIED = -3,    /* no grant for that reader */
	FZN_STREAMS_ERR_FULL = -4,      /* no longer answered, sec 704; kept for its value */
	FZN_STREAMS_ERR_BACKEND = -5,   /* the store refused, or cannot list */
	FZN_STREAMS_ERR_ROOM = -6       /* more than `cap`: `*count` says how many */
} fzn_streams_err_t;

const char *fzn_streams_err_str(fzn_streams_err_t err);

typedef struct fzn_stream_record {
	uint64_t seq;
	uint64_t at; /* seconds, when the host wrote it */
	size_t levels;
	uint8_t rendition[FZN_STREAM_LEVELS_MAX][FZN_STREAM_RENDITION_MAX];
	size_t rendition_len[FZN_STREAM_LEVELS_MAX];
} fzn_stream_record_t;

struct fzn_retain_rule;
typedef struct fzn_streams {
	const fzn_persist_ops_t *store;
	const fzn_hash_ops_t *hash;
	/* EACH RECORD A TRIM LET GO, sec 2136: its renditions' bytes, and the rule
	 * that had it go. NULL for none. */
	void (*on_gone)(void *ctx, const struct fzn_retain_rule *by, uint64_t bytes);
	void *on_gone_ctx;
} fzn_streams_t;

/* A name a stream may have: 1 to FZN_STREAM_NAME_MAX of [a-z0-9_]. */
int fzn_stream_name_ok(const char *name, size_t len);

/* KEEP `r` as `origin`'s record in stream `name`, when it is newer than the
 * last kept -- one held already is OK and changes nothing -- the record
 * FZN_STREAM_KEEP before it going. A host appending its own passes the next
 * seq (`fzn_streams_last` + 1). */
fzn_streams_err_t fzn_streams_keep(const fzn_streams_t *s, const char *name, size_t name_len,
                                   const uint8_t origin[32], const fzn_stream_record_t *r);

/* EVERY RECORD HELD OF EVERY STREAM, told a (stream, host) at a time and
 * newest first, sec 2138: `id` the host and `name` the stream's, the bytes
 * its renditions'. 1, or 0 where the store would not read. */
int fzn_streams_held(const fzn_streams_t *s,
                     int (*fn)(void *ctx, const uint8_t id[32], const uint8_t *name, size_t name_len,
                               uint64_t at_us, uint64_t bytes), void *ctx);

/* WHETHER `rule` REACHES `origin`'s stream `name`, as the trim asks. */
struct fzn_retain_rule;
int fzn_streams_rule_reaches(const struct fzn_retain_rule *rule, const uint8_t origin[32],
                             const uint8_t *name, size_t name_len);

/* TRIMMED BY THE RULES, sec 1609: every record held of every stream and
 * host, weighed by the streams rules `rules` (`log/retain.h`, those that
 * reach this host): a prune rule reaching it and past its limit, or a
 * streams policy that drops, lets it go, unless a keep rule reaching it is
 * within its own. An age is against the record's `at` and `now_s`; a count
 * is each (stream, host)'s newest. A record let go reads as never held,
 * which every reader of a stream already passes over. `*gone` (may be
 * NULL) counts them. MALFORMED for a store that cannot remove. */
struct fzn_retain_rule;
fzn_streams_err_t fzn_streams_trim(const fzn_streams_t *s, const struct fzn_retain_rule *rules,
                                   size_t n, uint64_t now_s, size_t *gone);

/* The last record kept of `origin`'s in `name`, 0 for none. */
uint64_t fzn_streams_last(const fzn_streams_t *s, const char *name, size_t name_len,
                          const uint8_t origin[32]);

/* WHERE AN ANSWER TO `since` BEGINS when `last` is the newest kept: the
 * first seq past `since` that the ring can still hold, 0 when nothing is
 * past it. An answer walks from here, so its work is the ring's size at
 * most, never the distance from `since` -- a new follower of a host that
 * has written a million fixes asks from 0. */
uint64_t fzn_streams_answer_from(uint64_t since, uint64_t last);

/* WHETHER THE OWNER OF A STREAM HAS FALLEN BACK, sec 2200: a reader that holds its records to
 * `since` asks one whose last is `last`, the owner having been put back from an older copy of
 * itself. It counted on from there, and the reader, which takes only what is past the last it
 * holds, dropped each new record until the count had caught up. The owner goes on from `since`.
 * A leap past FZN_STREAM_LEAP_MAX is no copy's age and is not believed: near the end of the
 * numbers there would be none left to go on with. */
#define FZN_STREAM_LEAP_MAX ((uint64_t)1u << 32)
int fzn_streams_fell_back(uint64_t since, uint64_t last);

/* A STREAM QUERY'S BODY, after its version and type: the name's length,
 * the name, and the last seq held of the asked host's records, 8 bytes
 * big-endian. ENCODE into `out`: its length, 0 for a name out of range
 * or no room. DECODE `len` bytes: 1 with `*name` pointing into `in`, 0
 * for bytes that are not exactly one query of a name a stream may have. */
#define FZN_STREAM_QUERY_MAX (1u + FZN_STREAM_NAME_MAX + 8u)
size_t fzn_streams_query_encode(const char *name, size_t name_len, uint64_t since, uint8_t *out,
                                size_t cap);
int fzn_streams_query_decode(const uint8_t *in, size_t len, const char **name, size_t *name_len,
                             uint64_t *since);

/* ONE RECORD as a host answers it, at `at` of `out`: the `at` past it, or
 * `at` itself when it does not fit in `cap` -- the shape
 * `fzn_streams_take` reads. */
size_t fzn_streams_record_put(const fzn_stream_record_t *r, uint8_t *out, size_t at, size_t cap);

/* RECORDS AS A HOST ANSWERED THEM -- `count` of them, each its seq and
 * time (8 bytes each, big-endian), its level count, and each level a
 * length byte and that many bytes -- kept as `origin`'s, the host that
 * answered: a host answers only about its own stream, and so writes
 * nowhere but there. `*taken` counts those newly kept or held already.
 * STOPPED AT THE FIRST NOT KEPT, sec 769, and that error returned: one
 * past it kept would move the head over it, and the next fetch, asking
 * from the head, would never ask for it again. MALFORMED where the bytes
 * end early or break the shape, those before it kept. */
fzn_streams_err_t fzn_streams_take(const fzn_streams_t *s, const char *name, size_t name_len,
                                   const uint8_t origin[32], const uint8_t *records, size_t len,
                                   size_t count, size_t *taken, uint64_t *stopped_at);

/* THE SEQ A HOST APPENDING ITS OWN NEXT WRITES, sec 769: one past the
 * last kept, and -- with no head to read, never written or lost -- one
 * past the highest the ring holds. A head lost and read as none restarted
 * the owner at 1, and every reader past it then took nothing until the
 * count caught up. */
uint64_t fzn_streams_next(const fzn_streams_t *s, const char *name, size_t name_len,
                          const uint8_t origin[32]);

/* Every host whose records of `name` are held here, walked into `cap`:
 * ROOM with `*count` the number held when there are more. sec 704. */
fzn_streams_err_t fzn_streams_origins(const fzn_streams_t *s, const char *name, size_t name_len,
                                      uint8_t (*out)[32], size_t cap, size_t *count);

/* EACH STREAM'S NAME any host's records are held of here, once, to `fn`, sec 2289. A grant is
 * filed by a hash of its stream's name, so whoever is to take every one back asks by these. */
fzn_streams_err_t fzn_streams_names(const fzn_streams_t *s, void (*fn)(void *ctx, const char *name, size_t name_len),
                                    void *ctx);

/* `origin`'s record `seq` in `name`. ABSENT when it is not kept, never
 * kept, or overwritten. */
fzn_streams_err_t fzn_streams_get(const fzn_streams_t *s, const char *name, size_t name_len,
                                  const uint8_t origin[32], uint64_t seq,
                                  fzn_stream_record_t *out);

/* GRANT `grantee` -- a contact's root or a group's id -- level `level` of
 * stream `name`, or with `level` negative take the grant away. */
fzn_streams_err_t fzn_streams_grant(const fzn_streams_t *s, const char *name, size_t name_len,
                                    const uint8_t grantee[32], int level);

/* The level `grantee` was granted of `name`; DENIED when none. */
fzn_streams_err_t fzn_streams_granted(const fzn_streams_t *s, const char *name, size_t name_len,
                                      const uint8_t grantee[32], unsigned *level);

/* `r` as a reader granted `level` is given it: that rendition alone, or the
 * coarsest the record has when it has fewer, as the record's only level. */
void fzn_streams_render(const fzn_stream_record_t *r, unsigned level, fzn_stream_record_t *out);

/*
 * WHO MAY ASK, sec 769: journey 5's authorization, judged here so a table
 * test can try a stream query with each wrong caller -- the handler sits
 * in fuzznetd, where no test reaches it. An asker is what this host knows
 * of a sender: a member of its estate, a standing contact's host, a host
 * one of this user's groups lists, or none of these -- a removed contact,
 * a host whose frame opened and nothing more -- with the finest level its
 * user is granted of the stream asked, -1 for none.
 */
typedef struct fzn_streams_asker {
	int member;     /* holds standing in this estate */
	int contact;    /* a standing contact's host */
	int group_host; /* listed by one of this user's groups */
	int level;      /* granted its user, or one of its groups; -1 for none */
} fzn_streams_asker_t;

/* A STREAM QUERY: NULL when answered, with `*whole` 1 for a member, given
 * every level, and 0 for anyone else, given `*level`'s rendition alone. */
const char *fzn_streams_refuse_query(const fzn_streams_asker_t *asker, int *whole,
                                     unsigned *level);

/* THE STREAM AND LOCATION VERBS over the local socket: the node's own
 * user's. A position is the most sensitive thing kept here, and who it is
 * granted to is that user's to say. NULL for its own user. */
const char *fzn_streams_refuse_local(fzn_origin_t origin);

#endif /* FZN_NODE_STREAMS_H */
