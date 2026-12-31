/* Which closed log segments to remove, and which entries of them: the
 * prune and keep rules. sec 460, the holder's retention of sec 456, and
 * the last of step 3; entries since sec 474.
 *
 * TWO KINDS OF RULE, as the holder put it (sec 456): a PRUNE rule limits --
 * "prune older than 7 days" -- and a KEEP rule expands -- "keep 7 days". So
 * every matching prune rule applies, and a matching keep rule protects what
 * it covers from all of them:
 *
 *     a segment goes  <=>  some matching prune rule marks it
 *                          and no matching keep rule protects it
 *
 * Each rule has one limit, over a program's closed segments, newest first:
 *
 *     age N    prune: closed longer than N ago      keep: closed within N
 *     size N   prune: past the newest N bytes       keep: within the newest N bytes
 *     count N  prune: past the newest N segments    keep: the newest N segments
 *
 * A segment straddling a size limit is inside it: the newest N bytes keep
 * every segment that begins within them.
 *
 * ENTRIES, BY LEVEL AND SUBSYSTEM, since sec 474 -- the holder's "stay
 * granular" of 2026-10-03. A rule naming a level set or a subsystem SELECTS
 * ENTRIES; one naming neither is a SEGMENT rule, as before. Over entries:
 *
 *     age N    prune: written longer than N ago     keep: written within N
 *     size N   prune: past the newest N bytes of    keep: within them
 *                     the entries it selects
 *     count N  prune: past the newest N entries     keep: the newest N
 *                     it selects
 *
 * and the two kinds combine as one rule does: an entry goes when a segment
 * rule prunes its segment or an entry rule prunes it, and no keep rule of
 * either kind protects it. A segment every entry of which goes is removed;
 * one some of which go is REWRITTEN without them (`log/pack.h`'s repack,
 * which keeps the chain). With no entry rule a segment goes whole or not at
 * all, exactly as before. A machine and a user are the directory's already
 * (sec 458). TEXT, since sec 477, selects the entries whose text holds a
 * substring -- the last of sec 428's selectors.
 *
 * THE CURRENT FILE IS NEVER A CANDIDATE: only closed segments, packed or
 * not, are planned over. Removing the oldest packed segments leaves the
 * chain verifiable from the oldest one kept, whose trailer names its prev.
 *
 * A RULE AS TEXT, one line, for configuration:
 *
 *     prune|keep PROGRAM|* [copy [source=NODEHEX]] [host=NODEHEX] [machine=MACHINEHEX]
 *                [level=LETTERS] [subsystem=PATH] [text=MATCH] age|size|count N[unit]
 *
 * LETTERS from `CEWNIVDT` (`level=DT`, debug and trace); PATH a subsystem
 * and everything below it (`subsystem=notes` is `notes` and `notes/sync`);
 * MATCH 1 to 64 bytes an entry's text must hold, a byte below 0x21, `%`,
 * `,` and 0x7f written `%XX` so the rule stays one line of words
 * (`text=link%20up`). No NUL.
 *
 * COPY, sec 483: a rule naming `copy` applies to the copies this node keeps
 * of other hosts' logs (`log/copy.h`), and only to them; one without it, to
 * this node's own. A copy is removed whole -- thinning it would leave
 * neither the source's bytes nor its signature -- so a copy rule names no
 * selector.
 *
 * SOURCE, sec 487: a copy rule naming `source=` -- the copied host's node
 * key, 64 hex digits -- applies to the copies of that host alone, wherever
 * they are kept; one without it, to every host's. Only a copy rule names
 * one. It is whose logs, where `host=` and `machine=` are who applies, so
 * `prune * copy source=B host=A age 7d` is "A keeps a week of B's".
 *
 * SCOPE, sec 480, the holder's "scopable": a rule naming `host=` -- a
 * node's key, 64 hex digits, which sec 430 makes one account's node --
 * applies on that node alone, and one naming `machine=` -- a machine-id,
 * 32 hex digits -- on every node of that machine. Both, on that node only
 * when it is on that machine. Neither: everywhere, as before. A scope says
 * where a rule applies, not which entries it selects, so a scoped rule is a
 * segment rule unless it also names a selector. Whoever applies rules asks
 * `fzn_retain_reaches` first, since a plan has no idea whose logs it is
 * planning over.
 *
 * WHAT DATA, sec 531: the holder's "the rule system needs to be the same
 * for all similar things, logs, messages, telemetry". A rule's second word
 * may name it:
 *     prune|keep log PROGRAM|* ...        a log rule, as above
 *     prune|keep messages|attachments [default] [contact=KEYHEX|*|all]
 *                [host=] [machine=] LIMIT N
 *     prune|keep history [host=] [machine=] LIMIT N   a note history rule
 *     prune|keep [log] PROGRAM|* [copy [source=]] archived [host=] [machine=] LIMIT N
 *                                  over the archive (sec 589), or its
 *                                  copies (sec 591), whole segments; no
 *                                  policy reaches it
 *     archive [log] PROGRAM|* [copy [source=]] [host=] [machine=] LIMIT N
 *                                  a log segment past N moved to the archive,
 *                                  the fossil class (sec 588): whole
 *                                  segments, this node's own log or, with
 *                                  `copy`, the copies (sec 590)
 * and a rule naming neither is a log rule, its second word the program, so
 * every rule written before reads as it did and keeps its text. A program
 * called `log`, `messages` or `attachments` is written `log PROGRAM`. A
 * MESSAGE RULE applies to conversations (`messages/messages.h`); an
 * ATTACHMENT RULE, sec 793, to the files sent in them, which nothing holds
 * by conversation yet, so none is applied. Over which conversations:
 *     contact=KEYHEX   that contact's alone
 *     contact=*        each contact's on its own -- the same as naming
 *                      none, as every rule before sec 793 did
 *     contact=all      every contact's together, as one: a size or count
 *                      over all their lines, newest month first
 * and age, size and count are over a conversation's lines newest first,
 * as over a program's entries; scope is as above. DEFAULT, sec 793: a rule
 * so marked applies to a contact only where no rule names that contact,
 * so `prune messages default size 1G` with `keep messages contact=A age
 * 10y` gives A ten years and everyone else a gigabyte; it names no
 * contact and is never `all`. Rules otherwise combine as a set, as below.
 * A message rule names no log selector, and the log's plans never weigh
 * it.
 * age units s, m, h, d (bare is seconds); size units K, M, G (bare is
 * bytes, powers of 1024); count takes no unit.
 *
 * A DEFAULT POLICY PER KIND, sec 566 -- the holder's "simple to write
 * rules to store everything and nothing":
 *     policy log|messages|attachments|history keep|drop [host=NODEHEX]
 *            [machine=MACHINEHEX]
 * Under `keep`, the default, what is above holds: an item goes when a
 * prune rule marks it and no keep rule protects it. Under `drop`, an item
 * is held only where a keep rule covers it, so `policy messages drop`
 * alone holds no conversation but the current month, and `policy log
 * drop` with `keep log * age 7d` holds a week of every log. One policy per
 * kind: a log policy reaches this node's own log and its copies alike,
 * whose data being a rule's selector (`copy`, `source=`). Scoped as a rule
 * is. WHERE TWO DISAGREE, KEEP WINS, as a keep rule wins over a prune:
 * the set semantics of sec 460 the holder kept over first-match chains.
 *
 * THINNED, sec 1615 -- the holder's history whose oldest values are thinned
 * out while the newest stay dense:
 *     thin [log] PROGRAM|* [host=] [machine=] [level=] subsystem=PATH
 *          [text=] age N every STEP
 * An entry the rule selects, written longer than N ago, is summed up with
 * the others of its STEP -- the same subsystem, the same key (its text to
 * the first comma), the same STEP-long window since the epoch -- into one
 * entry in their place (`log/thin.h` says what a summary holds). Several
 * thin rules make a ladder: `age 1d every 1m` and `age 30d every 1h` keep a
 * day as written, a month by the minute and the rest by the hour, the
 * coarsest step an entry's age has reached winning. A keep rule protecting
 * an entry protects it from thinning too, and a prune rule taking it takes
 * it whole. Only this node's own log, and only an entry rule: a copy is
 * kept whole (sec 483), and thinning a segment's every line by no selector
 * would sum up lines that are no figures.
 *
 * The plan is pure -- no clock, no files -- and the logger's backend does
 * the removing (`fzn_logger_retain`).
 */

#ifndef FZN_LOG_RETAIN_H
#define FZN_LOG_RETAIN_H

#include <stddef.h>
#include <stdint.h>

#include "entry.h"

typedef enum fzn_retain_err {
	FZN_RETAIN_OK = 0,
	FZN_RETAIN_ERR_MALFORMED = -1 /* a null, a rule that is not one */
} fzn_retain_err_t;

const char *fzn_retain_err_str(fzn_retain_err_t err);

typedef enum fzn_retain_kind {
	FZN_RETAIN_PRUNE = 1,
	FZN_RETAIN_KEEP = 2,
	/* A kind's default, sec 566: no program, selector or limit. */
	FZN_RETAIN_POLICY = 3,
	/* MOVED TO THE FOSSIL CLASS, sec 588: a log segment past its limit,
	 * packed, moved to the archive rather than removed. */
	FZN_RETAIN_ARCHIVE = 4,
	/* SUMMED UP BY THE STEP past its age, sec 1615: an entry rule over
	 * this node's own log. */
	FZN_RETAIN_THIN = 5
} fzn_retain_kind_t;

typedef enum fzn_retain_limit {
	FZN_RETAIN_AGE = 1,   /* microseconds */
	FZN_RETAIN_SIZE = 2,  /* bytes */
	FZN_RETAIN_COUNT = 3  /* segments */
} fzn_retain_limit_t;

/* Rules one plan or walk weighs: a command line's, a node's own and the
 * estate's (secs 475, 476). */
#define FZN_RETAIN_RULES_MAX 64u
/* The longest text a rule matches, sec 477. */
#define FZN_RETAIN_MATCH_MAX 64u
/* The longest list a records rule names, sec 855: a key's 64 bytes less
 * `list/`, the `/` after the name and a member of one byte. */
#define FZN_RETAIN_LIST_MAX 57u

/* What a rule's data is, sec 531. */
typedef enum fzn_retain_data {
	FZN_RETAIN_LOG = 0,
	FZN_RETAIN_MESSAGES = 1,
	/* A note's earlier versions, sec 581. */
	FZN_RETAIN_HISTORY = 2,
	/* The files sent in conversations, sec 793. */
	FZN_RETAIN_ATTACHMENTS = 3,
	/* A host's records, sec 815: `source=` whose, `text=` within the key,
	 * `list=NAME` a member of a list in it (sec 855); a count is each
	 * key's newest, per host. */
	FZN_RETAIN_RECORDS = 4,
	/* A host's streams' records, location's among them, sec 1609:
	 * `source=` whose, `text=` within the stream's name; a count is each
	 * (stream, host)'s newest. */
	FZN_RETAIN_STREAMS = 5
} fzn_retain_data_t;

typedef struct fzn_retain_rule {
	fzn_retain_kind_t kind;
	/* LOG for every rule written before sec 531. */
	fzn_retain_data_t data;
	/* A MESSAGE OR ATTACHMENT RULE's one conversation, by the contact's
	 * key; or, `all_contacts`, every one together (sec 793). Neither: each
	 * on its own. */
	int has_contact;
	uint8_t contact[32];
	int all_contacts;
	/* A DEFAULT, sec 793: applied to a contact only where no rule names
	 * it. */
	int is_default;
	char program[FZN_ENTRY_WORD_MAX + 1u]; /* "*" for every program */
	/* ENTRY SELECTORS, sec 474: bit `1 << level` per level, 0 for none
	 * named; a subsystem path, "" for none. Neither named: a segment rule. */
	uint16_t levels;
	char subsystem[FZN_ENTRY_SUBSYSTEM_MAX + 1u];
	/* A substring the entry's text must hold, `match_len` bytes, 0 for
	 * none. sec 477. */
	uint8_t match[FZN_RETAIN_MATCH_MAX];
	size_t match_len;
	/* A RECORDS RULE'S LIST, sec 855: the rule reaches a record only where
	 * one of its key's `/` words is a member in the list of this name
	 * (`node/records.h`) -- netcfgd's "keep the stations on the allow
	 * list". "" for none. */
	char list[FZN_RETAIN_LIST_MAX + 1u];
	/* TO COPIES, sec 483, rather than this node's own log; of one source
	 * host's alone, sec 487. */
	int copy;
	int has_source;
	uint8_t source[32];
	/* TO THE ARCHIVE, sec 589, rather than the live log: this node's
	 * archived segments, whole. */
	int archived;
	/* WHERE IT APPLIES, sec 480: one node, one machine, or both. */
	int has_host;
	uint8_t host[32];
	int has_machine;
	uint8_t machine[FZN_ENTRY_MACHINE_LEN];
	fzn_retain_limit_t limit;
	uint64_t value;
	/* A POLICY's: 1 drop, 0 keep. */
	int drop;
	/* A THIN RULE's step, microseconds, a whole number of seconds; 0 for
	 * every other kind. sec 1615. */
	uint64_t step;
} fzn_retain_rule_t;

/* WHETHER `data`'S DEFAULT IS DROP among `rules` (already selected for
 * where they reach): some policy of that kind says drop and none says
 * keep. */
int fzn_retain_policy_drops(const fzn_retain_rule_t *rules, size_t n, fzn_retain_data_t data);

/* THE DROP POLICY of `data` among `rules`, the first, or NULL: the rule what no
 * keep covers is let go by, where no prune marked it (sec 2136). */
const fzn_retain_rule_t *fzn_retain_drop_of(const fzn_retain_rule_t *rules, size_t n, fzn_retain_data_t data);

/* WHAT A TRIM LETS GO, told as it goes, sec 2136: `bytes` of one item, or of a
 * conversation's month, and `by` the rule that had it go -- the first prune
 * past its limit, or the drop policy. */
typedef void (*fzn_retain_gone_fn)(void *ctx, const fzn_retain_rule_t *by, uint64_t bytes);

/* Whether `rule` applies to the logs of the node `host` on the machine
 * `machine`: its scope names neither, or names them. sec 480. */
int fzn_retain_reaches(const fzn_retain_rule_t *rule, const uint8_t host[32],
                       const uint8_t machine[FZN_ENTRY_MACHINE_LEN]);

/* The rules of `in` that reach this node's OWN log, into `out` in order --
 * copy rules and message rules left out; how many. */
size_t fzn_retain_select_here(const fzn_retain_rule_t *in, size_t n, const uint8_t host[32],
                              const uint8_t machine[FZN_ENTRY_MACHINE_LEN],
                              fzn_retain_rule_t *out);

/* The COPY rules of `in` that reach this node, sec 483, and the log
 * policies that do, which reach copies too (sec 566). */
size_t fzn_retain_select_copies(const fzn_retain_rule_t *in, size_t n, const uint8_t host[32],
                                const uint8_t machine[FZN_ENTRY_MACHINE_LEN],
                                fzn_retain_rule_t *out);

/* The MESSAGE rules of `in` that reach this node, sec 531. */
size_t fzn_retain_select_messages(const fzn_retain_rule_t *in, size_t n, const uint8_t host[32],
                                  const uint8_t machine[FZN_ENTRY_MACHINE_LEN],
                                  fzn_retain_rule_t *out);

/* The RECORDS rules of `in` that reach this node, sec 815. */
size_t fzn_retain_select_records(const fzn_retain_rule_t *in, size_t n, const uint8_t host[32],
                                 const uint8_t machine[FZN_ENTRY_MACHINE_LEN],
                                 fzn_retain_rule_t *out);

/* The STREAMS rules of `in` that reach this node, sec 1609. */
size_t fzn_retain_select_streams(const fzn_retain_rule_t *in, size_t n, const uint8_t host[32],
                                 const uint8_t machine[FZN_ENTRY_MACHINE_LEN],
                                 fzn_retain_rule_t *out);

/* The ATTACHMENT rules of `in` that reach this node, sec 793. */
size_t fzn_retain_select_attachments(const fzn_retain_rule_t *in, size_t n,
                                     const uint8_t host[32],
                                     const uint8_t machine[FZN_ENTRY_MACHINE_LEN],
                                     fzn_retain_rule_t *out);

/* WHETHER RULE `r` OF `rules` APPLIES TO `contact`'S CONVERSATION, sec
 * 793: a rule of `data`, not a policy, naming that contact, or each or all
 * of them, or a default where no rule of `data` names it. */
int fzn_retain_applies_to(const fzn_retain_rule_t *rules, size_t n, size_t r,
                          fzn_retain_data_t data, const uint8_t contact[32]);

/* The rules of `in` over this node's ARCHIVE that reach it, sec 589. No
 * policy: a fossil stays until a rule prunes it. */
size_t fzn_retain_select_archived(const fzn_retain_rule_t *in, size_t n, const uint8_t host[32],
                                  const uint8_t machine[FZN_ENTRY_MACHINE_LEN],
                                  fzn_retain_rule_t *out);

/* The rules of `in` over this node's ARCHIVED COPIES that reach it, sec
 * 591: naming both `archived` and `copy`. `fzn_retain_select_source` then
 * narrows them to one source's. No policy. */
size_t fzn_retain_select_archived_copies(const fzn_retain_rule_t *in, size_t n,
                                         const uint8_t host[32],
                                         const uint8_t machine[FZN_ENTRY_MACHINE_LEN],
                                         fzn_retain_rule_t *out);

/* The HISTORY rules of `in` that reach this node, sec 581. */
size_t fzn_retain_select_history(const fzn_retain_rule_t *in, size_t n, const uint8_t host[32],
                                 const uint8_t machine[FZN_ENTRY_MACHINE_LEN],
                                 fzn_retain_rule_t *out);

/* The rules of `in` -- copy rules, as `fzn_retain_select_copies` gives --
 * that apply to the copies of the host `source`: those naming no source,
 * and those naming it. sec 487. */
size_t fzn_retain_select_source(const fzn_retain_rule_t *in, size_t n, const uint8_t source[32],
                                fzn_retain_rule_t *out);

/* Whether `rule` selects entries rather than segments. */
int fzn_retain_rule_selects_entries(const fzn_retain_rule_t *rule);

/* One closed segment of one program. */
typedef struct fzn_retain_segment {
	uint64_t closed_us; /* when it was closed */
	uint64_t bytes;     /* its size on disk */
} fzn_retain_segment_t;

/* A rule from its line. */
fzn_retain_err_t fzn_retain_parse(const char *line, size_t len, fzn_retain_rule_t *out);

/* The longest line `fzn_retain_text` writes, its NUL included. */
#define FZN_RETAIN_TEXT_MAX 256u

/* A rule as its line, in one spelling: the selectors in the order the
 * syntax gives them, the levels in `CEWNIVDT` order, and the number in the
 * largest unit that divides it. Two lines naming one rule -- `30d` and
 * `720h` -- give one text, so a rule kept under its text is kept once
 * (sec 475). NUL-terminated; its length in `*len`. */
fzn_retain_err_t fzn_retain_text(const fzn_retain_rule_t *rule, char *out, size_t cap,
                                 size_t *len);

/* THE PLAN for `program`'s `n` segments at `now_us`: `remove[i]` set to 1
 * for each that goes, 0 for each that stays. The segments may come in any
 * order. Segment rules only: an entry rule is not weighed here. */
fzn_retain_err_t fzn_retain_plan(const char *program, const fzn_retain_segment_t *segments,
                                 size_t n, const fzn_retain_rule_t *rules, size_t n_rules,
                                 uint64_t now_us, uint8_t *remove);

/* What the segment rules say of each segment, for the entry walk:
 * FZN_RETAIN_MARK_PRUNED when one prunes it, FZN_RETAIN_MARK_KEPT when one
 * keeps it, both or neither. */
#define FZN_RETAIN_MARK_PRUNED 1u
#define FZN_RETAIN_MARK_KEPT 2u
/* An archive rule marks it, sec 588: moved to the archive when packed and
 * not kept. Archive wins over prune -- the less destructive of the two --
 * so a segment marked ARCHIVED is never marked PRUNED as well. */
#define FZN_RETAIN_MARK_ARCHIVED 4u
fzn_retain_err_t fzn_retain_marks(const char *program, const fzn_retain_segment_t *segments,
                                  size_t n, const fzn_retain_rule_t *rules, size_t n_rules,
                                  uint64_t now_us, uint8_t *marks);

/* Whether any rule for `program` selects entries: without one, no segment
 * need be read. */
int fzn_retain_reads_entries(const char *program, const fzn_retain_rule_t *rules,
                             size_t n_rules);

/* THE ENTRY WALK: one program's entries, NEWEST FIRST across its segments
 * -- a segment's in reverse file order, the segments newest first -- each
 * judged by `fzn_retain_walk_entry`, which counts what each entry rule has
 * seen so a size or count limit falls where the newest N end. */
typedef struct fzn_retain_walk {
	const fzn_retain_rule_t *rules;
	size_t n_rules;
	uint64_t now_us;
	int applies[FZN_RETAIN_RULES_MAX];
	uint64_t seen[FZN_RETAIN_RULES_MAX];  /* entries the rule selected so far */
	uint64_t bytes[FZN_RETAIN_RULES_MAX]; /* and their bytes */
	/* WHEN AN ENTRY JUDGED IS NEXT TO BE JUDGED, sec 2219: the earliest that an
	 * age rule stops covering one, FZN_RETAIN_LAG later; UINT64_MAX for never.
	 * A caller sets it to that before the entries it asks about. */
	uint64_t next_us;
} fzn_retain_walk_t;

/* HOW LATE an entry's age may be seen to have passed `age` microseconds, where
 * the caller goes by `next_us`: a twenty-fourth of it, an hour at most. In a
 * log written all the time some line passes it every second, and a segment
 * would be read and packed again for each. */
#define FZN_RETAIN_LAG_MAX (3600ull * 1000000ull)
#define FZN_RETAIN_LAG(age) ((age) / 24u < FZN_RETAIN_LAG_MAX ? (age) / 24u : FZN_RETAIN_LAG_MAX)

/* Whether any rule for `program` selects entries by their number or bytes:
 * then what is newer than an entry says whether it goes. */
int fzn_retain_counts_entries(const char *program, const fzn_retain_rule_t *rules,
                              size_t n_rules);

fzn_retain_err_t fzn_retain_walk_init(fzn_retain_walk_t *walk, const char *program,
                                      const fzn_retain_rule_t *rules, size_t n_rules,
                                      uint64_t now_us);

/* 1 when the entry written at `time_us` at `level` by `subsystem`, saying
 * `text` (unescaped, `text_len` bytes), `bytes` long as a line, in a
 * segment the segment rules marked `mark`, goes. */
int fzn_retain_walk_entry(fzn_retain_walk_t *walk, uint8_t mark, uint64_t time_us,
                          fzn_entry_level_t level, const char *subsystem, const uint8_t *text,
                          size_t text_len, uint64_t bytes);

/* `fzn_retain_walk_entry`, and for an entry that stays, the STEP it is
 * thinned by into `*step` (sec 1615): the coarsest of the thin rules whose
 * age it is past, or 0 -- always 0 where a keep rule protects it or it
 * goes. */
int fzn_retain_walk_judge(fzn_retain_walk_t *walk, uint8_t mark, uint64_t time_us,
                          fzn_entry_level_t level, const char *subsystem, const uint8_t *text,
                          size_t text_len, uint64_t bytes, uint64_t *step);

/* ---- what a rule weighs, sec 2069 -------------------------------------- */

/* WHAT ONE SERIES OF SEGMENTS WEIGHS under the rules now and the rules then
 * -- the same set with one rule more -- the holder's "see the load created
 * by a new rule, beforehand" (2026-12-25). All in bytes; a rate a day. */
typedef struct fzn_retain_weight {
	uint64_t held;        /* closed bytes on disk now */
	uint64_t rate;        /* bytes written a day, measured, or the hint */
	uint64_t kept_now;    /* closed bytes the rules now keep at their next pass */
	uint64_t kept_then;   /* and the rules then */
	uint64_t steady_now;  /* held once the rules have run a long while */
	uint64_t steady_then;
	uint64_t grows_now;   /* bytes a day what is held grows by without end; 0 bounded */
	uint64_t grows_then;
	/* WHETHER THE RULES HOLD ANY OF WHAT COMES, so that it is taken from
	 * another host: not so where only a month no rule lets go is left. */
	int comes_now, comes_then;
	/* AN ENTRY RULE (a level, subsystem or text) or a thin rule weighed
	 * as though it took or kept whole segments: the figures are a bound,
	 * the most the rule could change, not what it will. */
	int bound;
} fzn_retain_weight_t;

/* THE LONGEST HISTORY WEIGHED: the synthetic segments a long run is
 * simulated over. Past it a segment stands for several, so a count rule is
 * weighed coarsely. */
#define FZN_RETAIN_WEIGH_SEGMENTS 16384u

/* ONE SERIES WEIGHED: `program`'s `n` closed segments under `now` and
 * `then`, rules already selected for the series (this host's own log, a
 * copy's source, the archive). AT ONCE by the plan over the segments as
 * they are; IN THE LONG RUN by the same plan over a history simulated at
 * the measured rate -- segments of the mean size, back twice the longest
 * limit either set names -- so a keep, a prune, a policy and their mix are
 * judged by the code that applies them. What the rules keep past the
 * first half of that history is growth without end, said a day.
 * `rate_hint` stands in for the rate where fewer than two segments, or less
 * than a minute of them, say it; `segment_hint` for the segment size where
 * none is held. */
fzn_retain_err_t fzn_retain_weigh(const char *program, const fzn_retain_segment_t *segments,
                                  size_t n, uint64_t rate_hint, uint64_t segment_hint,
                                  const fzn_retain_rule_t *now, size_t n_now,
                                  const fzn_retain_rule_t *then, size_t n_then,
                                  uint64_t now_us, fzn_retain_weight_t *out);

/* ONE THING HELD, told by a store as it walks what it holds, sec 2138: `id`
 * and `name` say whose series it is in -- a conversation's contact, a
 * record's host and key, a stream's origin and name, a note -- and are the
 * walk's; a series comes together. Written at `at_us`, `bytes` long. 0 ends
 * the walk. */
typedef int (*fzn_retain_held_fn)(void *ctx, const uint8_t id[32], const uint8_t *name, size_t name_len,
                                  uint64_t at_us, uint64_t bytes);

/* HOW A KIND HOLDS ITS SERIES, for `fzn_retain_weigh_series`. */
typedef struct fzn_retain_series {
	/* LET GO BY THE WHOLE MONTH and never the current one, as messages and
	 * attachments are: when this month began, or 0. A month at the rate is
	 * then the least any rule leaves. */
	uint64_t month_us;
	/* THE MOST ITEMS the store holds of it whatever the rules, 0 for none:
	 * a stream's ring. */
	uint64_t ring;
	/* EACH ITEM GIVEN STANDS FOR SO MANY, 0 as 1: a walk too long to hold
	 * is given merged, and a count is weighed by it. */
	uint64_t merged;
} fzn_retain_series_t;

/* ONE SERIES OF ANY KIND BUT THE LOG'S WEIGHED, sec 2138: its items, each a
 * segment, under the rules of that kind that reach the series -- which the
 * caller has selected, their selectors no longer read -- as
 * `fzn_retain_weigh` weighs a log's. What no rate can be read from is said
 * as it stands, held and not growing. */
fzn_retain_err_t fzn_retain_weigh_series(const fzn_retain_segment_t *items, size_t n,
                                         const fzn_retain_series_t *series,
                                         const fzn_retain_rule_t *now, size_t n_now,
                                         const fzn_retain_rule_t *then, size_t n_then,
                                         uint64_t now_us, fzn_retain_weight_t *out);

/* A RULE TOO HEAVY SAID IN WORDS THAT FIT A STATUS, sec 2086: the refusal of
 * `add retention` and `add estate-retention` past the estate's bounds,
 * "too heavy: add it with force to apply it anyway; 9.0 MB more held
 * (weigh/stored is 1.0 MB), 0 bytes more moved a day (weigh/moved is 1.0
 * GB)", and ", growing N a day without end" where the growth rises. The
 * force first and the figures after: a STATUS carries FZN_STATUS_WHY_MAX
 * (200) bytes of words, and the estimate as the window and the command line
 * draw it whole is `rule_weigh`'s. At most FZN_RETAIN_HEAVY_WORDS_MAX bytes
 * for any figures; its length, and `out` NUL-ended where `cap` holds it. */
#define FZN_RETAIN_HEAVY_WORDS_MAX 200u
size_t fzn_retain_heavy_words(uint64_t held_more, uint64_t moved_more, uint64_t grows_more,
                              uint64_t held_max, uint64_t moved_max, char *out, size_t cap);

#endif /* FZN_LOG_RETAIN_H */
