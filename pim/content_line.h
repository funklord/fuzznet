/*
 * CONTENT LINES, project.md sec 1617: the line grammar vCard (RFC 6350
 * section 3.3) and iCalendar (RFC 5545 section 3.1) share, read and
 * written once for both -- the first of sec 1616's steps toward an
 * address book and a calendar. Lifted from the KNotes importer
 * (`notes/import.c`), which reads through it.
 *
 *     [group "."] name *(";" param) ":" value CRLF
 *     param = param-name "=" param-value *("," param-value)
 *     param-value = paramtext / DQUOTE qsafe-text DQUOTE
 *
 * A long line is FOLDED: a CRLF followed by one space or tab continues
 * it, and unfolding removes the pair. A bare LF is taken for CRLF, as
 * the importers met in files people have. Names are compared without
 * case (RFC 5545 section 2), and are letters, digits and `-`. A group,
 * vCard's alone, is the same.
 *
 * NOTHING IS CUT. A logical line past the caller's buffer is consumed
 * and said to be TOO LONG, and the caller refuses what it belonged to.
 */
#ifndef FZN_PIM_CONTENT_LINE_H
#define FZN_PIM_CONTENT_LINE_H

#include <stddef.h>
#include <stdint.h>

/* Parameters one line keeps; a line with more is MALFORMED. */
#define FZN_CONTENT_LINE_PARAMS_MAX 16u

typedef enum fzn_content_line_err {
	FZN_CONTENT_LINE_OK = 0,
	FZN_CONTENT_LINE_END = 1,         /* no line left */
	FZN_CONTENT_LINE_MALFORMED = -1,  /* a null, or a line not in the grammar */
	FZN_CONTENT_LINE_TOO_LONG = -2    /* consumed, past the buffer */
} fzn_content_line_err_t;

/* One parameter: its name, and its values as written -- every value, the
 * commas between them and any quotes -- read one at a time by
 * `fzn_content_line_param_value`. */
typedef struct fzn_content_param {
	const uint8_t *name;
	size_t name_len;
	const uint8_t *values;
	size_t values_len;
} fzn_content_param_t;

/* One logical line, unfolded, every pointer into the caller's buffer. */
typedef struct fzn_content_line {
	const uint8_t *group; /* NULL for none */
	size_t group_len;
	const uint8_t *name;
	size_t name_len;
	fzn_content_param_t param[FZN_CONTENT_LINE_PARAMS_MAX];
	size_t params;
	const uint8_t *value; /* as written; TEXT escapes are the caller's */
	size_t value_len;
} fzn_content_line_t;

/* THE NEXT LOGICAL LINE of `len` bytes of `s` from `*at`, unfolded into
 * `buf` (`cap` bytes) and read into `out`; `*at` moved past it. An empty
 * line is passed over. OK, END, MALFORMED (the line consumed, `out` not
 * set), or TOO_LONG (likewise). */
fzn_content_line_err_t fzn_content_line_next(const uint8_t *s, size_t len, size_t *at, uint8_t *buf,
                                             size_t cap, fzn_content_line_t *out);

/* `fzn_content_line_next` IN vCard's DIALECTS, 2.1 included (sec 1622): a
 * parameter with no `=` (`TEL;CELL:`) is read as a TYPE value, and a
 * value whose line names QUOTED-PRINTABLE and ends in `=` continues on
 * the next physical line, the `=` dropped -- the soft line break, which
 * would otherwise end the line in the middle of a value. Not for
 * iCalendar, whose grammar has neither. */
fzn_content_line_err_t fzn_content_line_next_vcard(const uint8_t *s, size_t len, size_t *at, uint8_t *buf,
                                                   size_t cap, fzn_content_line_t *out);

/* Whether `line`'s name is `name`, without case. */
int fzn_content_line_is(const fzn_content_line_t *line, const char *name);

/* The parameter `name` of `line`, without case, or NULL. */
const fzn_content_param_t *fzn_content_line_param(const fzn_content_line_t *line, const char *name);

/* A PARAMETER'S NEXT VALUE from `*at` (0 for the first), quotes taken
 * off: 1 with it in `*value`/`*value_len`, 0 past the last. */
int fzn_content_line_param_value(const fzn_content_param_t *param, size_t *at, const uint8_t **value,
                                 size_t *value_len);

/* A TEXT VALUE's escapes read (RFC 5545 section 3.3.11, RFC 6350 section
 * 3.4): `\n` and `\N` a newline, `\\`, `\;`, `\,` the character; another
 * escaped character as itself. 1 with `*out_len` bytes in `out`, 0 when
 * it did not fit in `cap`, -1 for a NUL. */
int fzn_content_line_text(const uint8_t *value, size_t len, uint8_t *out, size_t cap,
                          size_t *out_len);

/* A DATE OR DATE-TIME VALUE (RFC 5545 section 3.3.4, 3.3.5): `YYYYMMDD`,
 * or `YYYYMMDDTHHMMSS` with a `Z` for UTC. */
typedef struct fzn_content_time {
	uint16_t year;
	uint8_t month, day, hour, minute, second;
	int has_time; /* a DATE-TIME, not a DATE */
	int utc;      /* ends `Z`; otherwise floating or by a TZID parameter */
} fzn_content_time_t;

/* 1 with it in `*out`, or 0 for anything else. */
int fzn_content_line_time(const uint8_t *value, size_t len, fzn_content_time_t *out);

/* A UTC DATE-TIME (or a DATE, at midnight UTC) as milliseconds since the
 * epoch; 0 for one that is not, or one before 1970. */
uint64_t fzn_content_time_utc_ms(const fzn_content_time_t *t);

/* ONE LINE WRITTEN: `name`, `params` (values written as given -- quote
 * one holding `;`, `:` or `,`), `:`, and `value`, its TEXT escapes added
 * where `text` is 1 (a newline as `\n`, and `\\`, `\;`, `\,`), folded at
 * 75 octets without splitting a UTF-8 character, ended CRLF. 1 with
 * `*len` bytes in `out`, NUL-terminated, or 0 when it does not fit or a
 * name is not one. */
int fzn_content_line_write(char *out, size_t cap, size_t *len, const char *name,
                           const fzn_content_param_t *params, size_t n_params, const uint8_t *value,
                           size_t value_len, int text);

/* A PARAMETER's VALUE AS A LINE WRITES IT, sec 1690: quoted where it
 * holds `;` or `:` -- and `,` where `list` is 0, a single value -- since
 * unquoted those end it. With `list` 1 each comma-separated element is
 * quoted alone, as a TYPE list is. 1 with `*n` bytes in `out`, or 0 for
 * one holding `"`, which no parameter value can, or no room. */
int fzn_content_param_quote(const uint8_t *v, size_t len, int list, uint8_t *out, size_t cap, size_t *n);

/* ONE LINE WRITTEN FROM ITS HEAD AS READ: `head` the name and parameters
 * as a line held them (`X-ABC;TYPE=home`, at most 1024 bytes), checked to
 * be that, then `:` and `value` as `fzn_content_line_write` writes it --
 * so a property read and not understood is written back as it came. */
int fzn_content_line_write_head(char *out, size_t cap, size_t *len, const uint8_t *head,
                                size_t head_len, const uint8_t *value, size_t value_len, int text);

#endif /* FZN_PIM_CONTENT_LINE_H */
