/* Time zones: pim/tz.h, sec 1620. */
#define _POSIX_C_SOURCE 200809L

#include "tz.h"
#include "../wire/generated/tzif.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifdef __ANDROID__
#include <sys/system_properties.h>
#endif

/* The largest zone file read: the biggest IANA ships is under 4 KiB. */
#define TZ_FILE_MAX (1024u * 1024u)
#define DAY 86400

/* ---- days ---------------------------------------------------------------- */

static int64_t days_from(int64_t y, int64_t m, int64_t d)
{
	int64_t era, yoe, doy, doe;

	y -= m <= 2;
	era = (y >= 0 ? y : y - 399) / 400;
	yoe = y - (era * 400);
	doy = ((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5) + d - 1;
	doe = (yoe * 365) + (yoe / 4) - (yoe / 100) + doy;
	return (era * 146097) + doe - 719468;
}

static int64_t year_of(int64_t z)
{
	int64_t era, doe, yoe, doy, mp, m;

	z += 719468;
	era = (z >= 0 ? z : z - 146096) / 146097;
	doe = z - (era * 146097);
	yoe = (doe - (doe / 1460) + (doe / 36524) - (doe / 146096)) / 365;
	doy = doe - ((365 * yoe) + (yoe / 4) - (yoe / 100));
	mp = ((5 * doy) + 2) / 153;
	m = mp < 10 ? mp + 3 : mp - 9;
	return yoe + (era * 400) + (m <= 2);
}

static int leap(int64_t y)
{
	return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
}

static int64_t floor_div(int64_t a, int64_t b)
{
	return a / b - ((a % b) != 0 && ((a < 0) != (b < 0)));
}

/* ---- the POSIX TZ string ------------------------------------------------- */

struct cursor {
	const char *s;
	size_t n, at;
};

static int peek(const struct cursor *c)
{
	return c->at < c->n ? (unsigned char)c->s[c->at] : -1;
}

/* A zone's abbreviation: three or more letters, or `<...>` of letters,
 * digits, `+` and `-`. */
static int abbreviation(struct cursor *c)
{
	size_t start = c->at;

	if (peek(c) == '<') {
		for (c->at++; c->at < c->n && c->s[c->at] != '>'; c->at++) {
			char ch = c->s[c->at];

			if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')
			      || ch == '+' || ch == '-'))
				return 0;
		}
		if (c->at == c->n || c->at - start < 4u)
			return 0;
		c->at++;
		return 1;
	}
	while (c->at < c->n && ((c->s[c->at] >= 'A' && c->s[c->at] <= 'Z') || (c->s[c->at] >= 'a' && c->s[c->at] <= 'z')))
		c->at++;
	return c->at - start >= 3u;
}

static int digits(struct cursor *c, long max, long *out)
{
	size_t start = c->at;
	long v = 0;

	while (c->at < c->n && c->s[c->at] >= '0' && c->s[c->at] <= '9' && c->at - start < 4u)
		v = (v * 10) + (c->s[c->at++] - '0');
	if (c->at == start || v > max)
		return 0;
	*out = v;
	return 1;
}

/* `[+-]hh[:mm[:ss]]`, hours to 167 as RFC 9636 allows, in seconds. */
static int clock_time(struct cursor *c, int32_t *out)
{
	long h, m = 0, s = 0;
	int negative = 0;

	if (peek(c) == '+' || peek(c) == '-')
		negative = c->s[c->at++] == '-';
	if (!digits(c, 167, &h))
		return 0;
	if (peek(c) == ':') {
		c->at++;
		if (!digits(c, 59, &m))
			return 0;
		if (peek(c) == ':') {
			c->at++;
			if (!digits(c, 59, &s))
				return 0;
		}
	}
	*out = (int32_t)((h * 3600) + (m * 60) + s) * (negative ? -1 : 1);
	return 1;
}

static int when(struct cursor *c, fzn_tz_when_t *w)
{
	long a, b, d;

	memset(w, 0, sizeof(*w));
	if (peek(c) == 'M') {
		c->at++;
		if (!digits(c, 12, &a) || a < 1 || peek(c) != '.')
			return 0;
		c->at++;
		if (!digits(c, 5, &b) || b < 1 || peek(c) != '.')
			return 0;
		c->at++;
		if (!digits(c, 6, &d))
			return 0;
		w->kind = 'M';
		w->month = (uint8_t)a;
		w->week = (uint8_t)b;
		w->day = (int16_t)d;
	} else if (peek(c) == 'J') {
		c->at++;
		if (!digits(c, 365, &d) || d < 1)
			return 0;
		w->kind = 'J';
		w->day = (int16_t)d;
	} else {
		if (!digits(c, 365, &d))
			return 0;
		w->kind = 'n';
		w->day = (int16_t)d;
	}
	w->time = 7200;
	if (peek(c) == '/') {
		c->at++;
		return clock_time(c, &w->time);
	}
	return 1;
}

fzn_tz_err_t fzn_tz_rule_parse(const char *text, size_t len, fzn_tz_rule_t *out)
{
	struct cursor c = { text, len, 0 };
	fzn_tz_rule_t r;
	int32_t west;

	if (!text || !out)
		return FZN_TZ_MALFORMED;
	memset(&r, 0, sizeof(r));
	if (!abbreviation(&c) || !clock_time(&c, &west))
		return FZN_TZ_MALFORMED;
	r.std_offset = -west;
	if (c.at < c.n) {
		if (!abbreviation(&c))
			return FZN_TZ_MALFORMED;
		r.has_dst = 1;
		r.dst_offset = r.std_offset + 3600;
		if (peek(&c) != ',' && peek(&c) != -1) {
			if (!clock_time(&c, &west))
				return FZN_TZ_MALFORMED;
			r.dst_offset = -west;
		}
		/* THE RULE, which a TZif footer always gives (RFC 9636 3.3). */
		if (peek(&c) != ',')
			return FZN_TZ_MALFORMED;
		c.at++;
		if (!when(&c, &r.start) || peek(&c) != ',')
			return FZN_TZ_MALFORMED;
		c.at++;
		if (!when(&c, &r.end))
			return FZN_TZ_MALFORMED;
	}
	if (c.at != c.n)
		return FZN_TZ_MALFORMED;
	*out = r;
	return FZN_TZ_OK;
}

/* The day, from 1970, `w` falls on in `year`. */
static int64_t when_day(const fzn_tz_when_t *w, int64_t year)
{
	static const uint8_t month_days[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
	int64_t first, z;
	int n, wd;

	if (w->kind == 'J')
		return days_from(year, 1, 1) + w->day - 1 + (leap(year) && w->day >= 60);
	if (w->kind == 'n')
		return days_from(year, 1, 1) + w->day;
	first = days_from(year, w->month, 1);
	n = month_days[w->month - 1u] + (w->month == 2u && leap(year));
	wd = (int)(((first + 4) % 7 + 7) % 7); /* 0 Sunday; 1970-01-01 a Thursday */
	z = first + ((w->day - wd + 7) % 7) + ((int64_t)(w->week - 1u) * 7);
	while (z - first >= n)
		z -= 7;
	return z;
}

/* The offset the rule gives at `utc`. */
static void rule_at(const fzn_tz_rule_t *r, int64_t utc, int32_t *utoff, int *isdst)
{
	int64_t year, start, end;
	int in;

	*utoff = r->std_offset;
	*isdst = 0;
	if (!r->has_dst)
		return;
	year = year_of(floor_div(utc + r->std_offset, DAY));
	/* A TRANSITION IS WRITTEN in the local time in force before it. */
	start = (when_day(&r->start, year) * DAY) + r->start.time - r->std_offset;
	end = (when_day(&r->end, year) * DAY) + r->end.time - r->dst_offset;
	in = start < end ? utc >= start && utc < end : !(utc >= end && utc < start);
	if (in) {
		*utoff = r->dst_offset;
		*isdst = 1;
	}
}

/* ---- the file ------------------------------------------------------------ */

void fzn_tz_free(fzn_tz_t *tz)
{
	if (!tz)
		return;
	free(tz->times);
	free(tz->type_of);
	free(tz->types);
	memset(tz, 0, sizeof(*tz));
}

fzn_tz_err_t fzn_tz_read(const uint8_t *bytes, size_t len, fzn_tz_t *out)
{
	situ_msg_t msg;
	situ_view_t block, head;
	uint32_t need1 = 0, need2 = 0, timecnt, typecnt, i;
	uint32_t at = 0;
	int wide;
	fzn_tz_t tz;

	if (!bytes || !out || len > TZ_FILE_MAX || len < 44u)
		return FZN_TZ_MALFORMED;
	memset(&tz, 0, sizeof(tz));
	situ_msg_init(&msg, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);
	if (fzn_tzif_block32_required(bytes, (uint32_t)len, &need1) != SITU_OK || need1 > len
	    || fzn_tzif_block32_view(&msg, 0, need1, &block) != SITU_OK
	    || fzn_tzif_block32_validate(block) != SITU_OK
	    || fzn_tzif_block32_head_view(block, &head) != SITU_OK)
		return FZN_TZ_MALFORMED;
	/* VERSION 2 AND LATER: the second block, with 64-bit times, is the
	 * one read, and a footer follows it. */
	wide = fzn_tzif_header_version_get(head) >= '2';
	if (wide) {
		at = need1;
		if (fzn_tzif_block64_required(bytes + at, (uint32_t)len - at, &need2) != SITU_OK
		    || need2 > len - at || fzn_tzif_block64_view(&msg, at, need2, &block) != SITU_OK
		    || fzn_tzif_block64_validate(block) != SITU_OK
		    || fzn_tzif_block64_head_view(block, &head) != SITU_OK)
			return FZN_TZ_MALFORMED;
	}
	timecnt = fzn_tzif_header_timecnt_get(head);
	typecnt = fzn_tzif_header_typecnt_get(head);
	if (typecnt > 256u)
		return FZN_TZ_MALFORMED;
	tz.times = malloc((timecnt ? timecnt : 1u) * sizeof(*tz.times));
	tz.type_of = malloc(timecnt ? timecnt : 1u);
	tz.types = malloc(typecnt * sizeof(*tz.types));
	if (!tz.times || !tz.type_of || !tz.types) {
		fzn_tz_free(&tz);
		return FZN_TZ_MEMORY;
	}
	for (i = 0; i < typecnt; i++) {
		situ_view_t t;

		if ((wide ? fzn_tzif_block64_types_at(block, i, &t) : fzn_tzif_block32_types_at(block, i, &t))
		    != SITU_OK) {
			fzn_tz_free(&tz);
			return FZN_TZ_MALFORMED;
		}
		tz.types[i].utoff = fzn_tzif_type_utoff_get(t);
		tz.types[i].isdst = fzn_tzif_type_isdst_get(t);
		/* RFC 9636 3.2: an offset of -89999 to 93599 seconds. */
		if (tz.types[i].utoff < -89999 || tz.types[i].utoff > 93599) {
			fzn_tz_free(&tz);
			return FZN_TZ_MALFORMED;
		}
	}
	tz.n_types = typecnt;
	{
		const uint8_t *of = wide ? fzn_tzif_block64_types_of_ptr(block) : fzn_tzif_block32_types_of_ptr(block);

		for (i = 0; i < timecnt; i++) {
			tz.times[i] = wide ? fzn_tzif_block64_times_get(block, i) : fzn_tzif_block32_times_get(block, i);
			tz.type_of[i] = of[i];
			/* ASCENDING, each naming a type there is (3.2). */
			if (of[i] >= typecnt || (i && tz.times[i] <= tz.times[i - 1u])) {
				fzn_tz_free(&tz);
				return FZN_TZ_MALFORMED;
			}
		}
	}
	tz.transitions = timecnt;
	/* THE FOOTER, 3.3: a newline, a TZ string (empty for none), a newline. */
	if (wide) {
		size_t f = (size_t)at + need2, e;

		if (f >= len || bytes[f] != '\n') {
			fzn_tz_free(&tz);
			return FZN_TZ_MALFORMED;
		}
		for (e = f + 1u; e < len && bytes[e] != '\n'; e++)
			;
		if (e == len) {
			fzn_tz_free(&tz);
			return FZN_TZ_MALFORMED;
		}
		if (e > f + 1u) {
			if (fzn_tz_rule_parse((const char *)bytes + f + 1u, e - f - 1u, &tz.rule) != FZN_TZ_OK) {
				fzn_tz_free(&tz);
				return FZN_TZ_MALFORMED;
			}
			tz.has_rule = 1;
		}
	}
	*out = tz;
	return FZN_TZ_OK;
}

static int name_ok(const char *name)
{
	size_t i, part = 0;

	if (!name || !name[0] || name[0] == '/' || strlen(name) > 128u)
		return 0;
	for (i = 0;; i++) {
		char c = name[i];

		if (c == '/' || c == '\0') {
			/* NO EMPTY, `.` OR `..` PART: nothing outside the zone tree. */
			if (i == part || (i - part == 1u && name[part] == '.')
			    || (i - part == 2u && name[part] == '.' && name[part + 1u] == '.'))
				return 0;
			if (c == '\0')
				return 1;
			part = i + 1u;
			continue;
		}
		if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'
		      || c == '+' || c == '-' || c == '.'))
			return 0;
	}
}

static fzn_tz_err_t zone_file(const char *name, fzn_tz_t *out);

/* A big-endian 32-bit number at `p`. */
static uint32_t be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/* ANDROID's ZONES ARE ONE FILE, sec 1689: a 24-byte head (`tzdata` and
 * its version, then the index's, the data's and the final part's
 * offsets, big-endian), an index of 52-byte entries -- a name of up to 40
 * bytes, NUL-padded, then its TZif's offset from the data and its length
 * -- and the TZif files. bionic reads its zones from it, and has no
 * zoneinfo tree. */
#define PACKED_HEAD 24u
#define PACKED_ENTRY 52u
#define PACKED_NAME 40u

static fzn_tz_err_t load_packed(const char *path, const char *name, fzn_tz_t *out)
{
	uint8_t head[PACKED_HEAD], entry[PACKED_ENTRY], *b;
	uint32_t index_at, data_at, at, len;
	size_t name_len = strlen(name), n;
	fzn_tz_err_t err = FZN_TZ_ABSENT;
	FILE *f;

	if (name_len >= PACKED_NAME || !(f = fopen(path, "rb")))
		return FZN_TZ_ABSENT;
	if (fread(head, 1u, sizeof(head), f) != sizeof(head) || memcmp(head, "tzdata", 6u)) {
		fclose(f);
		return FZN_TZ_MALFORMED;
	}
	index_at = be32(head + 12);
	data_at = be32(head + 16);
	if (data_at < index_at || fseek(f, (long)index_at, SEEK_SET) != 0) {
		fclose(f);
		return FZN_TZ_MALFORMED;
	}
	for (at = index_at; at + PACKED_ENTRY <= data_at; at += PACKED_ENTRY) {
		if (fread(entry, 1u, sizeof(entry), f) != sizeof(entry))
			break;
		if (memcmp(entry, name, name_len) || (name_len < PACKED_NAME && entry[name_len] != '\0'))
			continue;
		len = be32(entry + PACKED_NAME + 4u);
		if (len > TZ_FILE_MAX || fseek(f, (long)data_at + (long)be32(entry + PACKED_NAME), SEEK_SET) != 0) {
			err = FZN_TZ_MALFORMED;
			break;
		}
		if (!(b = malloc(len ? len : 1u))) {
			err = FZN_TZ_MEMORY;
			break;
		}
		n = fread(b, 1u, len, f);
		err = n != len ? FZN_TZ_MALFORMED : fzn_tz_read(b, n, out);
		free(b);
		break;
	}
	fclose(f);
	return err;
}

fzn_tz_err_t fzn_tz_load(const char *name, fzn_tz_t *out)
{
	fzn_tz_err_t err = zone_file(name, out);

	if (err == FZN_TZ_ABSENT) {
		static const char *const packed[] = { "/apex/com.android.tzdata/etc/tz/tzdata",
			                              "/system/usr/share/zoneinfo/tzdata" };
		const char *dir = getenv("TZDIR"), *root = getenv("ANDROID_TZDATA_ROOT");
		char path[512];
		size_t i;

		if (dir && dir[0] && (size_t)snprintf(path, sizeof(path), "%s/tzdata", dir) < sizeof(path)
		    && (err = load_packed(path, name, out)) != FZN_TZ_ABSENT)
			return err;
		/* WHERE THIS DEVICE's ZONES ARE, Android 10 on (fuzzypickles,
		 * 2026-12-05): the APEX, named. */
		if (root && root[0] && (size_t)snprintf(path, sizeof(path), "%s/etc/tz/tzdata", root) < sizeof(path)
		    && (err = load_packed(path, name, out)) != FZN_TZ_ABSENT)
			return err;
		for (i = 0; i < sizeof(packed) / sizeof(packed[0]); i++)
			if ((err = load_packed(packed[i], name, out)) != FZN_TZ_ABSENT)
				return err;
	}
	return err;
}

int fzn_tz_name_of_link(const char *target, char *out, size_t cap)
{
	const char *at = target ? strstr(target, "zoneinfo/") : NULL;
	size_t n;

	if (!at || !out)
		return 0;
	at += 9;
	/* A NAME UNDER IT, posix/ and right/ trees read as the zone itself. */
	if (!strncmp(at, "posix/", 6u))
		at += 6;
	n = strlen(at);
	if (!n || n >= cap || !name_ok(at))
		return 0;
	memcpy(out, at, n + 1u);
	return 1;
}

int fzn_tz_host_name(char *out, size_t cap)
{
	return fzn_tz_host_name_at("/etc/localtime", "/etc/timezone", out, cap);
}

int fzn_tz_host_name_at(const char *link_path, const char *name_path, char *out, size_t cap)
{
	const char *tz = getenv("TZ");
	char link[512];
	ssize_t n;
	FILE *f;

	if (!out || !cap)
		return 0;
	if (tz) {
		size_t len;

		if (*tz == ':')
			tz++;
		len = strlen(tz);
		if (!len || len >= cap)
			return 0;
		memcpy(out, tz, len + 1u);
		return 1;
	}
#ifdef __ANDROID__
	{
		char value[PROP_VALUE_MAX];
		const int got = __system_property_get("persist.sys.timezone", value);

		if (got > 0 && (size_t)got < cap) {
			memcpy(out, value, (size_t)got + 1u);
			return 1;
		}
	}
#endif
	n = link_path ? readlink(link_path, link, sizeof(link) - 1u) : -1;
	if (n > 0) {
		link[n] = '\0';
		if (fzn_tz_name_of_link(link, out, cap))
			return 1;
	}
	/* DEBIAN's OTHER RECORD of it, one line. */
	if (name_path && (f = fopen(name_path, "r")) != NULL) {
		char line[128];
		int ok = 0;

		if (fgets(line, sizeof(line), f)) {
			line[strcspn(line, "\r\n")] = '\0';
			if (line[0] && strlen(line) < cap && name_ok(line)) {
				memcpy(out, line, strlen(line) + 1u);
				ok = 1;
			}
		}
		fclose(f);
		return ok;
	}
	return 0;
}

fzn_tz_err_t fzn_tz_load_host(fzn_tz_t *out)
{
	char name[256];

	return fzn_tz_host_name(name, sizeof(name)) ? fzn_tz_load(name, out) : FZN_TZ_ABSENT;
}

/* One zone's file under the zone tree. */
static fzn_tz_err_t zone_file(const char *name, fzn_tz_t *out)
{
	const char *dir = getenv("TZDIR");
	char path[512];
	uint8_t *b;
	size_t n;
	FILE *f;
	fzn_tz_err_t err;
	int k;

	if (!out || !name_ok(name))
		return FZN_TZ_MALFORMED;
	if (!dir || !dir[0])
		dir = "/usr/share/zoneinfo";
	k = snprintf(path, sizeof(path), "%s/%s", dir, name);
	if (k <= 0 || (size_t)k >= sizeof(path))
		return FZN_TZ_MALFORMED;
	if (!(f = fopen(path, "rb")))
		return errno == ENOENT || errno == ENOTDIR ? FZN_TZ_ABSENT : FZN_TZ_MALFORMED;
	if (!(b = malloc(TZ_FILE_MAX + 1u))) {
		fclose(f);
		return FZN_TZ_MEMORY;
	}
	n = fread(b, 1u, TZ_FILE_MAX + 1u, f);
	fclose(f);
	err = n > TZ_FILE_MAX ? FZN_TZ_MALFORMED : fzn_tz_read(b, n, out);
	free(b);
	return err;
}

/* ---- the answers --------------------------------------------------------- */

void fzn_tz_offset_at(const fzn_tz_t *tz, int64_t utc, int32_t *utoff, int *isdst)
{
	int32_t off = 0;
	int dst = 0;

	if (tz && tz->n_types) {
		if (!tz->transitions || utc >= tz->times[tz->transitions - 1u]) {
			/* PAST THE LAST, the footer's rule; or the last type. */
			if (tz->has_rule && (tz->transitions == 0u || utc >= tz->times[tz->transitions - 1u])) {
				rule_at(&tz->rule, utc, &off, &dst);
			} else {
				const fzn_tz_type_t *t =
				        &tz->types[tz->transitions ? tz->type_of[tz->transitions - 1u] : 0u];

				off = t->utoff;
				dst = t->isdst;
			}
		} else if (utc < tz->times[0]) {
			/* BEFORE THE FIRST, type 0 (RFC 9636 3.2). */
			off = tz->types[0].utoff;
			dst = tz->types[0].isdst;
		} else {
			size_t lo = 0, hi = tz->transitions - 1u;

			/* The last transition at or before `utc`. */
			while (lo < hi) {
				size_t mid = lo + ((hi - lo + 1u) / 2u);

				if (tz->times[mid] <= utc)
					lo = mid;
				else
					hi = mid - 1u;
			}
			off = tz->types[tz->type_of[lo]].utoff;
			dst = tz->types[tz->type_of[lo]].isdst;
		}
	}
	if (utoff)
		*utoff = off;
	if (isdst)
		*isdst = dst;
}

void fzn_tz_local_date(const fzn_tz_t *tz, int64_t utc, int *year, int *month, int *day)
{
	int32_t off = 0;
	int64_t local, z, era, doe, yoe, doy, mp;

	if (tz)
		fzn_tz_offset_at(tz, utc, &off, NULL);
	local = utc + off;
	/* THE DAY, rounded down for an instant before 1970 too, then Howard
	 * Hinnant's civil_from_days. */
	z = (local >= 0 ? local / 86400 : -((-local + 86399) / 86400)) + 719468;
	era = (z >= 0 ? z : z - 146096) / 146097;
	doe = z - era * 146097;
	yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
	doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
	mp = (5 * doy + 2) / 153;
	*day = (int)(doy - (153 * mp + 2) / 5 + 1);
	*month = (int)(mp < 10 ? mp + 3 : mp - 9);
	*year = (int)(yoe + era * 400 + (*month <= 2));
}

int64_t fzn_tz_to_utc(const fzn_tz_t *tz, int64_t local)
{
	int32_t before, after, o;
	int ok_before, ok_after;

	/* THE OFFSETS A DAY EITHER SIDE: transitions are months apart, so a
	 * wall-clock time is one of these, both (an overlap) or neither (a
	 * gap). */
	fzn_tz_offset_at(tz, local - DAY, &before, NULL);
	fzn_tz_offset_at(tz, local + DAY, &after, NULL);
	fzn_tz_offset_at(tz, local - before, &o, NULL);
	ok_before = o == before;
	fzn_tz_offset_at(tz, local - after, &o, NULL);
	ok_after = o == after;
	if (ok_before && ok_after)
		/* TWICE: the first, the larger offset's instant. */
		return local - (before > after ? before : after);
	if (ok_after)
		return local - after;
	/* A GAP, or the offset before it: placed by the offset before. */
	return local - before;
}
