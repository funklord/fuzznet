/*
 * TIME ZONES, project.md sec 1620: an IANA zone read from its TZif file
 * (RFC 9636; the layout `pim/tzif.situ`), so a calendar's `TZID=Europe/
 * Stockholm` turns a wall-clock time into an instant and back -- the part
 * sec 1616 names that events, tasks and alarms share.
 *
 * The file's transitions answer for the times they cover, and its footer's
 * POSIX TZ string (`CET-1CEST,M3.5.0,M10.5.0/3`) for every time after the
 * last, so a recurrence a century ahead is placed by the rule the zone
 * keeps now. Leap seconds are not counted: calendars, like POSIX time,
 * leave them out.
 *
 * A WALL-CLOCK TIME THAT IS NOT ONE, or is two, is placed as RFC 5545
 * section 3.3.5 says: a time in a gap (02:30 as clocks go forward) by the
 * offset before the gap, so it falls an hour later; a time that occurs
 * twice (as clocks go back) at the first of the two.
 *
 * Times are seconds since 1970-01-01 UTC; a wall-clock time is the same
 * count read as if the zone were UTC.
 */
#ifndef FZN_PIM_TZ_H
#define FZN_PIM_TZ_H

#include <stddef.h>
#include <stdint.h>

typedef enum fzn_tz_err {
	FZN_TZ_OK = 0,
	FZN_TZ_MALFORMED = -1, /* a null, a name not one, a file not TZif */
	FZN_TZ_ABSENT = -2,    /* no such zone on this host */
	FZN_TZ_MEMORY = -3
} fzn_tz_err_t;

/* One rule of a POSIX TZ string's daylight time: a day and a time. */
typedef struct fzn_tz_when {
	char kind;     /* 'M' month.week.day, 'J' Julian 1-365, 'n' 0-365 */
	int16_t day;   /* J and n: the day; M: the weekday, 0 Sunday */
	uint8_t month; /* M */
	uint8_t week;  /* M: 1-5, 5 the last */
	int32_t time;  /* seconds after local midnight, 7200 by default */
} fzn_tz_when_t;

/* A POSIX TZ string read: standard time's offset, and daylight time's
 * where there is one, as seconds EAST of UTC (the string writes west). */
typedef struct fzn_tz_rule {
	int32_t std_offset;
	int has_dst;
	int32_t dst_offset;
	fzn_tz_when_t start, end;
} fzn_tz_rule_t;

typedef struct fzn_tz_type {
	int32_t utoff;
	int isdst;
} fzn_tz_type_t;

/* A zone: its transitions, each the type in force from it, and the rule
 * after the last. Owned; `fzn_tz_free` lets it go. */
typedef struct fzn_tz {
	int64_t *times;
	uint8_t *type_of;
	size_t transitions;
	fzn_tz_type_t *types;
	size_t n_types;
	int has_rule;
	fzn_tz_rule_t rule;
} fzn_tz_t;

/* A POSIX TZ string, `len` bytes. */
fzn_tz_err_t fzn_tz_rule_parse(const char *text, size_t len, fzn_tz_rule_t *out);

/* A TZif file's `len` bytes into `out`. */
fzn_tz_err_t fzn_tz_read(const uint8_t *bytes, size_t len, fzn_tz_t *out);

/* THE ZONE `name` (`Europe/Stockholm`) from `$TZDIR`, or
 * /usr/share/zoneinfo: a name of letters, digits and `_+-/`, no `..` part
 * and no leading `/`, so a TZID from somebody's invitation cannot name a
 * file outside the zone tree. Where no file has it, Android's one packed
 * `tzdata` (sec 1689): `$TZDIR/tzdata`, `$ANDROID_TZDATA_ROOT/etc/tz/tzdata`
 * as bionic's host build reads, then the APEX's and the system's. */
fzn_tz_err_t fzn_tz_load(const char *name, fzn_tz_t *out);

/* THIS HOST's ZONE, sec 1689, for a floating time: TZ's where it is set
 * and not empty; else the system's -- the `persist.sys.timezone`
 * property on Android, where an app's process has no TZ, else the zone
 * /etc/localtime links to, else /etc/timezone's first line. 1 with its
 * name in `out`, or 0 where none is named (TZ set empty means UTC). */
int fzn_tz_host_name(char *out, size_t cap);
/* The same with the system's two records at `link_path` (a link, as
 * /etc/localtime) and `name_path` (a name, as /etc/timezone) rather than
 * /etc's, for a test or a host with another root. */
int fzn_tz_host_name_at(const char *link_path, const char *name_path, char *out, size_t cap);
/* THE ZONE A LINK NAMES, its path past `zoneinfo/`, as /etc/localtime's
 * target is: 1 with it in `out`, or 0 for a path naming none. */
int fzn_tz_name_of_link(const char *target, char *out, size_t cap);
/* The host's zone loaded: FZN_TZ_ABSENT where none is named. */
fzn_tz_err_t fzn_tz_load_host(fzn_tz_t *out);

void fzn_tz_free(fzn_tz_t *tz);

/* The offset east of UTC, and whether it is daylight time, at the instant
 * `utc`. */
void fzn_tz_offset_at(const fzn_tz_t *tz, int64_t utc, int32_t *utoff, int *isdst);
/* THE DATE IT IS in `tz` (NULL for UTC) at the instant `utc`, seconds
 * since 1970: a day as a person there names it, not the UTC day, which
 * east of UTC is yesterday just after midnight and west of it tomorrow
 * late in the evening (fuzzypickles, inbox 20261206T2321Z). */
void fzn_tz_local_date(const fzn_tz_t *tz, int64_t utc, int *year, int *month, int *day);

/* The instant of the wall-clock time `local`, placed as the header says. */
int64_t fzn_tz_to_utc(const fzn_tz_t *tz, int64_t local);

#endif /* FZN_PIM_TZ_H */
