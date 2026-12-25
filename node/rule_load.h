/*
 * THE LOAD EACH RULE MAKES, sec 2068: the holder's estates run to hundreds of
 * machines and two to four times as many hosts, and a rule -- keep the copies
 * of every host's logs, land a file on every machine -- multiplies by them. So
 * every rule that makes work has an id, and the work it causes is counted
 * against it: requests asked for it and their bytes each way, the requests
 * other hosts asked for it and served here, the bytes it stored and pruned,
 * and the loop time spent on it. Read by `list rule-load`, `get rule-cost
 * ID`, the procedure `ruleload` (asked of any host of the estate), and kept
 * across a restart.
 *
 * AN ID IS WHAT THE RULE SAYS, not where it is kept: the first eight bytes of
 * a SHA-256 of its class and its canonical text -- a retention rule's
 * `fzn_retain_text`, a named file's name -- so one rule has one id on every
 * host that holds it, and the estate's sums add up by id. A rule changed is
 * a new rule, its load counted afresh; the old one's stays until its day has
 * gone by. Built-in behaviour no rule names -- a log copied because nothing
 * says drop -- is counted against a DEFAULT pseudo-rule of its kind, so the
 * load nothing was written for is seen too.
 *
 * THE WINDOWS: each count is kept in 24 hourly buckets and a total since the
 * row was first counted. The last hour is this hour's bucket and the share of
 * the one before that this hour has not yet covered; the last day, the 24
 * buckets. Rows are kept in the persist slot FZN_PERSIST_RULE_LOAD, written at
 * most every FZN_RULE_LOAD_SAVE_S and when the daemon stops.
 *
 * BOUNDED, because an id comes off another host's request too: at most
 * FZN_RULE_LOAD_ROWS_MAX rows, the least recently counted giving its place
 * and its totals to the evicted row, so the table's sums stay whole. Rules
 * this host holds are a few hundred at the most; the bound is against a peer
 * naming ids at random.
 *
 * WHAT THE OTHERS READ (budgets, suspension, the dry-run estimate): the ids,
 * `fzn_rule_load_get` and `fzn_rule_load_window`. Nothing here judges a load;
 * it is counted.
 */
#ifndef FZN_NODE_RULE_LOAD_H
#define FZN_NODE_RULE_LOAD_H

#include <stddef.h>
#include <stdint.h>

#include "../local/vocabulary.h"
#include "../chain/authz.h"

#define FZN_RULE_ID_LEN 8u
#define FZN_RULE_ID_HEX (2u * FZN_RULE_ID_LEN)
/* A rule's words for a person, cut: a retention rule's text is at most 256. */
#define FZN_RULE_LABEL_MAX 96u
#define FZN_RULE_LOAD_HOURS 24u
#define FZN_RULE_LOAD_ROWS_MAX 4096u
#define FZN_RULE_LOAD_SAVE_S 300u

/* WHAT KIND OF RULE: the first byte its id is made from, and its word. */
typedef enum fzn_rule_class {
	FZN_RULE_UNKNOWN = 0,  /* an id another host named, not held here */
	FZN_RULE_RETAIN = 1,   /* a retention rule, by its text (log/retain.h) */
	FZN_RULE_DEFAULT = 2,  /* what no rule names: a kind's built-in behaviour */
	FZN_RULE_NAMED = 3,    /* a named file subscribed to (sec 1821) */
	FZN_RULE_CATALOG = 4,  /* a file catalog granted and pulled (sec 2056) */
	FZN_RULE_WATCH = 5,    /* a stream or a host watched (secs 821, 1867) */
	FZN_RULE_CALL = 6,     /* a call at the estate or a group (sec 872) */
	FZN_RULE_ALARM = 7,    /* an alarm's check (sec 1817) */
	FZN_RULE_CLASSES
} fzn_rule_class_t;

/* WHAT IS COUNTED, each in hours, a day and in total. */
typedef enum fzn_rule_count {
	FZN_RULE_ASKS = 0,       /* requests asked for the rule */
	FZN_RULE_UP,             /* their bytes sent */
	FZN_RULE_DOWN,           /* and their answers' bytes */
	FZN_RULE_SERVED,         /* other hosts' requests for it answered here */
	FZN_RULE_SERVED_IN,      /* their bytes */
	FZN_RULE_SERVED_OUT,     /* and the answers' */
	FZN_RULE_STORED,         /* bytes it had kept here */
	FZN_RULE_PRUNED,         /* bytes it had let go here */
	FZN_RULE_LOOP_US,        /* the loop's time spent on it, microseconds */
	FZN_RULE_COUNTS
} fzn_rule_count_t;

/* The class's word, as the listings say it. */
const char *fzn_rule_class_name(fzn_rule_class_t cls);
/* The count's word. */
const char *fzn_rule_count_name(fzn_rule_count_t count);

/* THE ID of a rule of `cls` saying `text` (`len` bytes). */
void fzn_rule_id_of(fzn_rule_class_t cls, const void *text, size_t len, uint8_t id[FZN_RULE_ID_LEN]);
/* As 16 hex and a NUL, and back: 1 for 16 hex digits. */
void fzn_rule_id_hex(const uint8_t id[FZN_RULE_ID_LEN], char out[FZN_RULE_ID_HEX + 1u]);
int fzn_rule_id_parse(const char *hex, size_t len, uint8_t id[FZN_RULE_ID_LEN]);

typedef struct fzn_rule_load_row {
	uint8_t id[FZN_RULE_ID_LEN];
	fzn_rule_class_t cls;
	char label[FZN_RULE_LABEL_MAX + 1u];
	/* THE BUCKETS: hours[0] is the hour `hour` (hours since the epoch), hours[i]
	 * the one i before it. */
	uint64_t hour;
	uint64_t hours[FZN_RULE_LOAD_HOURS][FZN_RULE_COUNTS];
	uint64_t totals[FZN_RULE_COUNTS];
	uint64_t first_s, last_s;
	int dirty;
} fzn_rule_load_row_t;

/* THE TABLE: zeroed, it is ready. Its rows are grown as rules are counted. */
typedef struct fzn_rule_load {
	fzn_rule_load_row_t *rows;
	size_t n, cap;
	/* WHAT ROWS GIVEN UP CARRIED, in total. */
	uint64_t evicted[FZN_RULE_COUNTS];
	size_t evictions;
	uint64_t saved_s;
} fzn_rule_load_t;

void fzn_rule_load_free(fzn_rule_load_t *t);

/* THE RULE NAMED: its row found or made, its class and its words kept (a
 * label of `label_len` bytes, cut, NULL for none). NULL only where no memory
 * could be had. */
fzn_rule_load_row_t *fzn_rule_load_note(fzn_rule_load_t *t, const uint8_t id[FZN_RULE_ID_LEN],
                                        fzn_rule_class_t cls, const char *label, size_t label_len,
                                        uint64_t now_s);

/* `amount` ADDED to `count` of the rule `id` at `now_s` (seconds since the
 * epoch), its row made as UNKNOWN where it has none. */
void fzn_rule_load_count(fzn_rule_load_t *t, const uint8_t id[FZN_RULE_ID_LEN], fzn_rule_count_t count,
                         uint64_t amount, uint64_t now_s);

/* `id`'s row, or NULL. */
const fzn_rule_load_row_t *fzn_rule_load_get(const fzn_rule_load_t *t, const uint8_t id[FZN_RULE_ID_LEN]);

/* THE LAST HOUR'S AND THE LAST DAY'S of every count, at `now_s`. */
void fzn_rule_load_window(const fzn_rule_load_row_t *row, uint64_t now_s, uint64_t hour[FZN_RULE_COUNTS],
                          uint64_t day[FZN_RULE_COUNTS]);

/* A ROW'S WEIGHT for ordering: its day's bytes, asked and served, stored. */
uint64_t fzn_rule_load_weight(const fzn_rule_load_row_t *row, uint64_t now_s);

/* EVERY ROW, heaviest first by its day, to `each`; how many there are. */
size_t fzn_rule_load_rows(const fzn_rule_load_t *t, uint64_t now_s,
                          void (*each)(void *ctx, const fzn_rule_load_row_t *row), void *ctx);

/* KEPT: a row as the slot holds it (`node/rule_load_row.situ`), and back.
 * The length written, 0 where it does not fit; 1 when a row read. */
#define FZN_RULE_LOAD_ROW_BYTES_MAX (3u + FZN_RULE_ID_LEN + FZN_RULE_LABEL_MAX + 8u * (3u + FZN_RULE_COUNTS \
                                     + FZN_RULE_LOAD_HOURS * FZN_RULE_COUNTS))
size_t fzn_rule_load_pack(const fzn_rule_load_row_t *row, uint8_t *out, size_t cap);
int fzn_rule_load_unpack(const uint8_t *bytes, size_t len, const uint8_t id[FZN_RULE_ID_LEN],
                         fzn_rule_load_row_t *row);
/* A row read back into the table, as `fzn_rule_load_note` makes one -- or,
 * where the rule was counted since the start already, added to that row hour
 * by hour, so a restart loses neither. */
int fzn_rule_load_restore(fzn_rule_load_t *t, const fzn_rule_load_row_t *row);

/* ONE ROW'S LINE, as the procedure `ruleload` answers and `list rule-load`
 * lists: `ID CLASS DAY HOUR TOTAL LABEL`, DAY, HOUR and TOTAL each the nine
 * counts joined by commas, LABEL escaped as a word. Its length, 0 where it
 * does not fit `cap`. */
size_t fzn_rule_load_line(const fzn_rule_load_row_t *row, uint64_t now_s, char *out, size_t cap);

/* THE VERBS, this node's own user's:
 *
 *   list rule-load [FROM]   `ok TOTAL FROM LINE...`, each a row's line with
 *                           its spaces as commas -- `ID,CLASS,DAY...,HOUR...,
 *                           TOTAL...,LABEL` -- heaviest first, as many as fit
 *                           one reply from the FROMth.
 *   get rule-cost ID        `ok ID CLASS DAY HOUR TOTAL FIRST LAST LABEL`, its
 *                           counts as the line's, FIRST and LAST seconds.
 *
 * 0 for a request that is not one. */
size_t fzn_rule_load_local(const fzn_rule_load_t *t, uint64_t now_s, fzn_origin_t origin,
                           const fzn_request_t *request, char *reply, size_t cap);

#endif /* FZN_NODE_RULE_LOAD_H */
