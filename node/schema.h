/*
 * THE SETTINGS FUZZNET DECLARES, and an extension's beside them, sec 686:
 * `state/schema.h` is the entry. Every cell fuzznet reads is here, from the
 * readers in `node/settings.c`, `node/daemon.c`, `node/admin.c` and
 * `node/stickers.c`; an extension's (`node/daemon.h`) are asked after, and a
 * key both claim is refused when the daemon starts.
 *
 * THE VERBS, any local caller's -- a declaration says nothing of anybody's
 * configuration:
 *
 *   list schema [PREFIX] [FROM]
 *                           the declared keys PREFIX opens, fuzznet's and
 *                           then the extension's: `ok TOTAL FROM KEY,TYPE,
 *                           SCOPES,MIN,MAX,DEFAULT,UNIT,FLAGS,SUMMARY ...`,
 *                           as many as fit one reply from the FROMth. A
 *                           FROM is all digits; anything else a PREFIX.
 *                           SCOPES is `estate`, `host` or `estate+host`;
 *                           FLAGS `restart`, `sensitive`, `advanced` and
 *                           `verb` joined by `+`, or `-`; DEFAULT, UNIT and
 *                           SUMMARY escaped (`local/escape.h`), `-` when
 *                           empty. A key ending in `/` is a family.
 *   get schema KEY          the one row KEY is, a family's instance
 *                           answered as its family: `ok ROW`.
 */
#ifndef FZN_NODE_SCHEMA_H
#define FZN_NODE_SCHEMA_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "../state/schema.h"
#include "../state/setting.h"
#include "../local/vocabulary.h"
#include "../chain/authz.h"

/* FUZZNET'S OWN, in the order `list schema` gives them: since sec 1412
 * made from node/settings_registry.situ's rows on first use. */
const fzn_schema_entry_t *fzn_node_schema_own(void);
extern const size_t fzn_node_schema_own_n;

typedef struct fzn_node_schema {
	/* An extension's declarations, NULL and 0 for none. */
	const fzn_schema_entry_t *extra;
	size_t n_extra;
} fzn_node_schema_t;

/* THE ENTRY `key` IS, fuzznet's first; NULL when nobody declares it. */
const fzn_schema_entry_t *fzn_node_schema_find(const fzn_node_schema_t *schema, const uint8_t *key,
                                               size_t len);

/* EACH DECLARATION `list schema PREFIX` lists, in its order -- every one
 * for an empty prefix -- or, `exact`, the one `get schema KEY` answers, as
 * the binary leg reads them (sec 2019): handed to `each`, which returns 0
 * to stop. The number handed on. */
size_t fzn_node_schema_each(const fzn_node_schema_t *schema, const uint8_t *key, size_t len, int exact,
                            int (*each)(void *ctx, const fzn_schema_entry_t *e), void *ctx);

/* A SETTING THIS HOST CANNOT USE, sec 984: why, when `s` sets a declared
 * cell this host reads -- the estate's, or `own`'s host cell -- to a value
 * its declaration refuses; NULL otherwise. `*entry` gets the declaration,
 * whose default its readers fall back to. Such a record is kept, as sec
 * 686 has every record another host wrote; this says so. */
const char *fzn_node_schema_unusable(const fzn_node_schema_t *schema, const fzn_setting_t *s,
                                     const uint8_t own[FZN_PUBKEY_LEN],
                                     const fzn_schema_entry_t **entry);

/* AN EXTENSION'S DECLARATIONS, before they are taken: NULL when every one
 * has a key, a type and a scope and none claims a cell fuzznet or an
 * earlier one of them declares; else the first offending key. */
const char *fzn_node_schema_refused(const fzn_schema_entry_t *extra, size_t n);

/* AN ENTRY AS `list schema` SAYS IT, one word: its length, or 0 where it does not fit. */
size_t fzn_node_schema_row(const fzn_schema_entry_t *e, char *out, size_t cap);

/* A LOG LEVEL BY NAME OR LETTER, as `log/level` and `--log-level` take it:
 * 1 (critical) to 8 (trace), or 0 for neither. */
int fzn_node_schema_log_level(const uint8_t *value, size_t len);

/* A CONVERSATION'S MUTE, `message/mute/KEY` and `message/muteall/KEY`, secs 2153
 * and 2180: `on`, for good; `off`;
 * or `until T for S`, T seconds since 1970 and S how many it was asked for.
 * 1 for a mute, `*until` 0 for good; 0 for `off`; -1 for neither. */
#define FZN_NODE_MUTE_FOR_MAX 31622400u	/* a year and a day */
#define FZN_NODE_MUTE_UNTIL_MAX 99999999999ull
int fzn_node_mute_read(const uint8_t *value, size_t len, uint64_t *until, uint64_t *span);
/* WHETHER IT STANDS at `now`, `*left` the seconds left of it, 0 for good. One
 * that has passed does not; nor one with more than twice its length to go,
 * which a clock set back since would otherwise make as long as the clock was
 * wrong: an hour's mute is never past two. */
int fzn_node_mute_stands(const uint8_t *value, size_t len, uint64_t now, uint64_t *left);

/* QUIET HOURS, `message/hours/KEY`, sec 2288: `HH:MM-HH:MM`, each day or on the days after it, as
 * `22:00-07:00 mtwtf--`, a letter or `-` for each from Monday; or `off`. They begin on the days
 * named and may run past midnight; of two times the same they are a whole day. */
typedef struct fzn_node_hours {
	uint16_t from, to; /* minutes after midnight */
	uint8_t days;      /* Monday the lowest bit; 0 for none */
} fzn_node_hours_t;
/* The longest value, with its NUL. */
#define FZN_NODE_HOURS_LEN 20u
/* 1 for hours, 0 for `off`, -1 for neither. */
int fzn_node_hours_read(const uint8_t *value, size_t len, fzn_node_hours_t *out);
/* Its length in `out`, or 0 where `h` is no hours. */
size_t fzn_node_hours_write(char out[FZN_NODE_HOURS_LEN], const fzn_node_hours_t *h);
/* WHETHER THEY HOLD `second` of the day `weekday`, 0 for Monday: 1 and `*left` the seconds till
 * they end, those of a day after that go on where these end among them, a week at the most, and
 * `*since` how long ago they began; else 0 and `*next` the seconds till they begin, 0 for never. */
int fzn_node_hours_stand(const fzn_node_hours_t *h, unsigned weekday, uint32_t second, uint32_t *left, uint32_t *since, uint32_t *next);

/* HOW MANY SECONDS PASS between `now`, which the clock on the wall shows as `t`, and that clock
 * moved by `by` seconds: an hour more or fewer over a change of summer time. */
uint64_t fzn_node_wall_away(const struct tm *t, uint64_t now, int64_t by);

/* WHICH PICTURE A DEVICE'S PERSON LAST CHOSE THERE, `person/picture`, sec 2225, a
 * host's own cell read on every host of the user's: the picture's hash in hex, or
 * `none`, zeros in `hash`. 1 where it reads as one. */
int fzn_node_picture_word_read(const uint8_t *value, size_t len, uint8_t hash[32]);

/* WHAT A DEVICE'S PERSON LAST CALLED THEMSELVES THERE, `person/name`, sec 2267, as
 * the picture is: `called NAME`, or `none`, no bytes in `name`. 1 where it reads as
 * one; the name is into `value`, and whether it is a contact name the caller's to ask. */
int fzn_node_name_word_read(const uint8_t *value, size_t len, const uint8_t **name, size_t *name_len);

/* A CONTACT REQUEST REFUSED, `contact/refused/ROOT`, sec 2292, a host's own cell read on every
 * host of the user's: `until T`, what ROOT asks that runs out at T at the latest, in seconds;
 * or `until T known`, and whatever says that the two are contacts already. 1 or 2, 0 for neither. */
#define FZN_NODE_REFUSED_LEN 32u
int fzn_node_refused_read(const uint8_t *value, size_t len, uint64_t *until);
/* WHETHER SUCH A WORD COVERS a request running out at `expires`, which `knows` or not. */
int fzn_node_refused_covers(const uint8_t *value, size_t len, uint64_t expires, int knows);

/* A PERSON BLOCKED, `contact/blocked/KEY`, sec 2293, a host's own cell read on every host of the
 * user's, the latest standing: their whole key in hex, of which the cell's name holds 24 bytes,
 * and after a space what this user called them, as a setting carries a name; or `off`. 1 blocked,
 * 0 no longer, -1 for neither. NAME into `value`, 0 bytes of it for none. */
int fzn_node_blocked_read(const uint8_t *value, size_t len, uint8_t key[FZN_PUBKEY_LEN], const uint8_t **name, size_t *name_len);

/* A CONVERSATION PUT AWAY, `message/away/KEY`, sec 2168, a host's own cell read
 * on every host of the user's: `away T after A of KEY`, T when it was put away,
 * in ms, A when the newest line from another that was there then was written, 0
 * for none, and KEY the whole key, of which the cell's name holds 24 bytes; or
 * `back T`. 1 away, 0 back, -1 for neither. */
#define FZN_NODE_AWAY_LEN 128u
int fzn_node_away_read(const uint8_t *value, size_t len, uint64_t *at, uint64_t *after, uint8_t key[FZN_PUBKEY_LEN]);
/* THE SAME WRITTEN into `out`, FZN_NODE_AWAY_LEN bytes: its length, or 0 for a T
 * that does not fit. `key` NULL writes `back`. */
size_t fzn_node_away_write(char *out, uint64_t at, uint64_t after, const uint8_t *key);
/* WHETHER ONE PUT AWAY STAYS SO: not once a line from another written after A is
 * there, `said` the newest one's time, unless it is muted here -- it asks for
 * no attention, so what is said in it does not bring it back either. */
int fzn_node_away_stays(uint64_t after, uint64_t said, int muted);

/* The verbs above; 0 for a request that is not one. */
size_t fzn_node_schema_local(void *ctx, fzn_origin_t origin, const fzn_request_t *request,
                             char *reply, size_t cap);

#endif /* FZN_NODE_SCHEMA_H */
