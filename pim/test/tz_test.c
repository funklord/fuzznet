/*
 * tz_test -- time zones, project.md sec 1620: four IANA zones read from
 * pim/test/zoneinfo (tzdata 2026b, copied as the system ships them, and
 * loaded through TZDIR as a host's would be); the footer's POSIX rule
 * checked against the file's own transitions, hour by hour from 2010 to
 * 2037, by cutting the transitions at 2010; RFC 5545's placing of a time
 * in a gap and a time that occurs twice; POSIX strings beyond the four;
 * names that would leave the zone tree refused; and each file cut at every
 * length and mangled, in buffers of exactly its length for `sancheck`.
 * Run from the tree's root, where the fixtures are.
 */
#define _POSIX_C_SOURCE 200809L

#include "../tz.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int checks, failures;

#define CHECK(cond, what)                                                            \
	do {                                                                         \
		checks++;                                                            \
		if (!(cond)) {                                                       \
			failures++;                                                  \
			fprintf(stderr, "  FAIL tz_test.c:%d: %s\n", __LINE__, what); \
		}                                                                    \
	} while (0)

#define DIR "pim/test/zoneinfo"

static const char *const ZONES[4] = { "Europe/Stockholm", "America/New_York", "Asia/Kolkata",
	                              "Australia/Sydney" };

static uint8_t *slurp(const char *zone, size_t *len)
{
	char path[256];
	FILE *f;
	uint8_t *b;
	long n;

	(void)snprintf(path, sizeof(path), DIR "/%s", zone);
	if (!(f = fopen(path, "rb")))
		return NULL;
	if (fseek(f, 0, SEEK_END) != 0 || (n = ftell(f)) <= 0 || fseek(f, 0, SEEK_SET) != 0
	    || !(b = malloc((size_t)n)) || fread(b, 1u, (size_t)n, f) != (size_t)n) {
		fclose(f);
		return NULL;
	}
	fclose(f);
	*len = (size_t)n;
	return b;
}

static int32_t offset(const fzn_tz_t *tz, int64_t utc)
{
	int32_t o;

	fzn_tz_offset_at(tz, utc, &o, NULL);
	return o;
}

static void test_zones(void)
{
	fzn_tz_t tz;
	int isdst = 9;
	int32_t o = 0;

	CHECK(setenv("TZDIR", DIR, 1) == 0 && fzn_tz_load("Europe/Stockholm", &tz) == FZN_TZ_OK
	              && tz.transitions > 100u && tz.has_rule && tz.rule.std_offset == 3600
	              && tz.rule.dst_offset == 7200,
	      "Stockholm loads through TZDIR, its footer CET-1CEST read");
	fzn_tz_offset_at(&tz, 1700000000, &o, &isdst);
	CHECK(o == 3600 && isdst == 0, "2023-11-14 in Stockholm: CET");
	fzn_tz_offset_at(&tz, 1719792000, &o, &isdst);
	CHECK(o == 7200 && isdst == 1, "2024-07-01: CEST");
	CHECK(offset(&tz, 4102444800) == 3600 && offset(&tz, 4118083200) == 7200,
	      "and in 2100, past every transition, by the footer's rule");
	CHECK(offset(&tz, -5000000000) == 4332,
	      "in 1811, Stockholm's local mean time, +1:12:12");
	/* 2024-03-31 02:30 does not exist (01:00 UTC clocks went to 03:00):
	 * placed by the offset before, so 01:30 UTC; 2024-10-27 02:30 occurs
	 * twice: the first, CEST, 00:30 UTC. 03:30 in March is CEST. */
	CHECK(fzn_tz_to_utc(&tz, 1711852200) == 1711848600, "a time in the spring gap, placed by the offset before");
	CHECK(fzn_tz_to_utc(&tz, 1729996200) == 1729989000, "a time that occurs twice, at the first");
	CHECK(fzn_tz_to_utc(&tz, 1711855800) == 1711848600 && fzn_tz_to_utc(&tz, 1700000000 + 3600) == 1700000000,
	      "an ordinary summer and winter time");
	fzn_tz_free(&tz);

	CHECK(fzn_tz_load("America/New_York", &tz) == FZN_TZ_OK
	              && fzn_tz_to_utc(&tz, 1710037800) == 1710055800
	              && fzn_tz_to_utc(&tz, 1730597400) == 1730611800,
	      "New York: 2024-03-10 02:30 is 07:30 UTC, 2024-11-03 01:30 the first, EDT's");
	fzn_tz_free(&tz);
	CHECK(fzn_tz_load("Asia/Kolkata", &tz) == FZN_TZ_OK && offset(&tz, 1700000000) == 19800
	              && offset(&tz, 4118083200) == 19800 && !tz.rule.has_dst,
	      "Kolkata: half an hour past the hour, no daylight time");
	fzn_tz_free(&tz);
	CHECK(fzn_tz_load("Australia/Sydney", &tz) == FZN_TZ_OK && offset(&tz, 1700000000) == 39600
	              && offset(&tz, 1719792000) == 36000 && offset(&tz, 4102444800) == 39600,
	      "Sydney: daylight time across the new year, the rule's start after its end");
	fzn_tz_free(&tz);
	CHECK(fzn_tz_load("Europe/Nowhere", &tz) == FZN_TZ_ABSENT, "a zone not there is said absent");
}

/* THE RULE AGAINST THE FILE: the transitions cut at 2010, so the footer
 * answers what the file's own answer for 2010 to 2037 is. */
static void test_rule_matches_file(void)
{
	size_t z;

	for (z = 0; z < 4u; z++) {
		fzn_tz_t whole, cut;
		size_t keep;
		int64_t t;
		int differ = 0;

		if (fzn_tz_load(ZONES[z], &whole) != FZN_TZ_OK || fzn_tz_load(ZONES[z], &cut) != FZN_TZ_OK) {
			CHECK(0, "a fixture would not load");
			continue;
		}
		for (keep = 0; keep < cut.transitions && cut.times[keep] < 1262304000; keep++)
			;
		cut.transitions = keep;
		for (t = 1262304000 + 3600; t < 2145916800; t += 3600)
			differ += offset(&whole, t) != offset(&cut, t);
		if (differ)
			fprintf(stderr, "    %s: %d hours differ\n", ZONES[z], differ);
		CHECK(differ == 0, "the footer's rule gives every hour of 2010 to 2037 as the file does");
		fzn_tz_free(&whole);
		fzn_tz_free(&cut);
	}
}

static void test_rules(void)
{
	static const struct {
		const char *text;
		int ok;
		int32_t std, dst;
	} R[] = {
		{ "UTC0", 1, 0, 0 },
		{ "<+0330>-3:30", 1, 12600, 0 },
		{ "EST5EDT,M3.2.0,M11.1.0", 1, -18000, -14400 },
		{ "IST-2IDT,M3.4.4/26,M10.5.0", 1, 7200, 10800 },
		{ "<-03>3<-02>,M3.5.0/-2,M10.5.0/-1", 1, -10800, -7200 },
		{ "AEST-10AEDT,M10.1.0,M4.1.0/3", 1, 36000, 39600 },
		{ "XYZ1ABC2,J60/1:30,300", 1, -3600, -7200 },
		{ "XX0", 0, 0, 0 },
		{ "EST5EDT", 0, 0, 0 },
		{ "EST5EDT,M13.1.0,M11.1.0", 0, 0, 0 },
		{ "EST5EDT,M3.6.0,M11.1.0", 0, 0, 0 },
		{ "EST", 0, 0, 0 },
		{ "<+03", 0, 0, 0 },
		{ "UTC0 ", 0, 0, 0 },
	};
	size_t i;
	int all = 1;

	for (i = 0; i < sizeof(R) / sizeof(R[0]); i++) {
		fzn_tz_rule_t r;
		fzn_tz_err_t e = fzn_tz_rule_parse(R[i].text, strlen(R[i].text), &r);
		int good = R[i].ok ? e == FZN_TZ_OK && r.std_offset == R[i].std
		                             && (!r.has_dst || r.dst_offset == R[i].dst)
		                   : e == FZN_TZ_MALFORMED;

		if (!good)
			fprintf(stderr, "    %s\n", R[i].text);
		all = all && good;
	}
	CHECK(all, "POSIX TZ strings read, and malformed ones refused");
	{
		/* ISRAEL'S START IS "26:00 on the Thursday": Friday 02:00. */
		fzn_tz_rule_t r;
		fzn_tz_t tz;

		memset(&tz, 0, sizeof(tz));
		CHECK(fzn_tz_rule_parse("IST-2IDT,M3.4.4/26,M10.5.0", 26u, &r) == FZN_TZ_OK, "Israel's rule");
		tz.has_rule = 1;
		tz.rule = r;
		tz.n_types = 1u;
		tz.types = (fzn_tz_type_t[1]){ { 7200, 0 } };
		/* 2024-03-28 is the fourth Thursday; 26:00 is 2024-03-29 02:00 IST,
		 * 00:00 UTC. */
		CHECK(offset(&tz, 1711670400 - 1) == 7200 && offset(&tz, 1711670400) == 10800,
		      "a transition at 26:00 falls on the next day");
	}
}

static void test_names(void)
{
	static const char *const BAD[] = { "../Europe/Stockholm", "/etc/passwd", "Europe/../../x",
		                           "Europe//Stockholm", "Europe/./Stockholm", "", "Europe/Stock holm",
		                           "Europe/Stockholm/" };
	fzn_tz_t tz;
	size_t i;
	int all = 1;

	for (i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++)
		all = all && fzn_tz_load(BAD[i], &tz) == FZN_TZ_MALFORMED;
	CHECK(all, "a name that would leave the zone tree, or is not one, is refused");
}

static uint32_t next_rand(uint32_t *seed)
{
	*seed = (*seed * 1103515245u) + 12345u;
	return (*seed >> 16) & 0x7fffu;
}

static void test_mangled(void)
{
	size_t z, bad = 0, read = 0;
	uint32_t seed = 3u;

	for (z = 0; z < 4u; z++) {
		size_t len = 0, cut, i;
		uint8_t *whole = slurp(ZONES[z], &len);

		if (!whole) {
			CHECK(0, "a fixture would not read");
			continue;
		}
		for (cut = 0; cut < len; cut++) {
			uint8_t *m = malloc(cut ? cut : 1u);
			fzn_tz_t tz;

			if (!m)
				break;
			memcpy(m, whole, cut);
			if (fzn_tz_read(m, cut, &tz) == FZN_TZ_OK) {
				read++;
				(void)offset(&tz, 1700000000);
				(void)fzn_tz_to_utc(&tz, 1700000000);
				fzn_tz_free(&tz);
			}
			free(m);
		}
		for (i = 0; i < 4000u; i++) {
			uint8_t *m = malloc(len);
			fzn_tz_t tz;
			unsigned k, rounds = 1u + next_rand(&seed) % 4u;

			if (!m)
				break;
			memcpy(m, whole, len);
			for (k = 0; k < rounds; k++)
				m[next_rand(&seed) % len] = (uint8_t)next_rand(&seed);
			if (fzn_tz_read(m, len, &tz) == FZN_TZ_OK) {
				size_t t;

				for (t = 0; t < tz.transitions; t++)
					bad += tz.type_of[t] >= tz.n_types || (t && tz.times[t] <= tz.times[t - 1u]);
				(void)offset(&tz, 4118083200);
				(void)fzn_tz_to_utc(&tz, 1700000000);
				fzn_tz_free(&tz);
			}
			free(m);
		}
		free(whole);
	}
	CHECK(bad == 0u, "a mangled zone that reads names only types it has, its times rising");
	CHECK(read == 0u, "a zone cut short is never read");
}

/* ---- the host's zone, and Android's packed zones, sec 1689 ---- */

static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}

static void test_host(void)
{
	static const char *const packed_zones[2] = { "America/New_York", "Europe/Stockholm" };
	char name[256], dir[256], path[320], link[512], sub[300], records[3][300];
	const char *tmp = getenv("TMPDIR");
	const char *old_tz = getenv("TZ"), *old_dir = getenv("TZDIR");
	char kept_tz[256] = "", kept_dir[256] = "";
	uint8_t head[24] = { 0 }, entry[52];
	fzn_tz_t tz;
	FILE *f;
	size_t i, at = 0, len[2] = { 0, 0 };
	uint8_t *zone[2];
	ssize_t n;

	if (old_tz)
		snprintf(kept_tz, sizeof(kept_tz), "%s", old_tz);
	if (old_dir)
		snprintf(kept_dir, sizeof(kept_dir), "%s", old_dir);
	CHECK(fzn_tz_name_of_link("/usr/share/zoneinfo/Europe/Stockholm", name, sizeof(name))
	              && !strcmp(name, "Europe/Stockholm"),
	      "/etc/localtime's target names its zone");
	CHECK(fzn_tz_name_of_link("../usr/share/zoneinfo/posix/America/New_York", name, sizeof(name))
	              && !strcmp(name, "America/New_York"),
	      "a relative one under posix/ too");
	CHECK(!fzn_tz_name_of_link("/etc/hosts", name, sizeof(name))
	              && !fzn_tz_name_of_link("/x/zoneinfo/../../etc/passwd", name, sizeof(name))
	              && !fzn_tz_name_of_link("/x/zoneinfo/", name, sizeof(name)),
	      "a path naming no zone, or climbing out, names none");
	setenv("TZ", ":Europe/Stockholm", 1);
	CHECK(fzn_tz_host_name(name, sizeof(name)) && !strcmp(name, "Europe/Stockholm"), "TZ named, its : off");
	setenv("TZ", "", 1);
	CHECK(!fzn_tz_host_name(name, sizeof(name)), "TZ set empty is UTC: no zone named");
	unsetenv("TZ");
	n = readlink("/etc/localtime", link, sizeof(link) - 1u);
	if (n > 0) {
		char want[256];

		link[n] = '\0';
		if (fzn_tz_name_of_link(link, want, sizeof(want)))
			CHECK(fzn_tz_host_name(name, sizeof(name)) && !strcmp(name, want),
			      "TZ unset: the zone /etc/localtime links to, as POSIX has it (fuzzypickles 20261204T2112Z)");
	}
	/* A PACKED tzdata of two zones, in a directory with no zone tree. */
	(void)snprintf(dir, sizeof(dir), "%s/fzn-tz-packed-XXXXXX", tmp && tmp[0] ? tmp : "/tmp");
	zone[0] = slurp(packed_zones[0], &len[0]);
	zone[1] = slurp(packed_zones[1], &len[1]);
	CHECK(mkdtemp(dir) && zone[0] && zone[1], "fixture: a directory and two zones' files");
	/* AT etc/tz/tzdata UNDER IT, where ANDROID_TZDATA_ROOT names it. */
	(void)snprintf(sub, sizeof(sub), "%s/etc", dir);
	(void)mkdir(sub, 0700);
	(void)snprintf(sub, sizeof(sub), "%s/etc/tz", dir);
	(void)mkdir(sub, 0700);
	(void)snprintf(path, sizeof(path), "%s/tzdata", sub);
	if ((f = fopen(path, "wb")) != NULL && zone[0] && zone[1]) {
		memcpy(head, "tzdata2024a", 11u);
		put_be32(head + 12, 24u);
		put_be32(head + 16, 24u + 2u * 52u);
		put_be32(head + 20, (uint32_t)(24u + 2u * 52u + len[0] + len[1]));
		fwrite(head, 1u, sizeof(head), f);
		for (i = 0; i < 2u; i++) {
			memset(entry, 0, sizeof(entry));
			memcpy(entry, packed_zones[i], strlen(packed_zones[i]));
			put_be32(entry + 40, (uint32_t)at);
			put_be32(entry + 44, (uint32_t)len[i]);
			fwrite(entry, 1u, sizeof(entry), f);
			at += len[i];
		}
		fwrite(zone[0], 1u, len[0], f);
		fwrite(zone[1], 1u, len[1], f);
		fclose(f);
	}
	setenv("TZDIR", sub, 1);
	unsetenv("ANDROID_TZDATA_ROOT");
	memset(&tz, 0, sizeof(tz));
	CHECK(fzn_tz_load("Europe/Stockholm", &tz) == FZN_TZ_OK && offset(&tz, 1736935200) == 3600
	              && offset(&tz, 1752573600) == 7200,
	      "Stockholm read from the packed file, an hour ahead in winter and two in summer");
	fzn_tz_free(&tz);
	memset(&tz, 0, sizeof(tz));
	CHECK(fzn_tz_load("America/New_York", &tz) == FZN_TZ_OK && offset(&tz, 1736935200) == -18000,
	      "and New York, the entry after the first");
	fzn_tz_free(&tz);
	memset(&tz, 0, sizeof(tz));
	CHECK(fzn_tz_load("Europe/Stock", &tz) == FZN_TZ_ABSENT && fzn_tz_load("Asia/Kolkata", &tz) == FZN_TZ_ABSENT,
	      "a name's beginning, or a zone it does not hold, is absent");
	/* WITH TZDIR naming a directory that holds neither, the packed file
	 * where ANDROID_TZDATA_ROOT says. */
	setenv("TZDIR", dir, 1);
	memset(&tz, 0, sizeof(tz));
	CHECK(fzn_tz_load("Europe/Stockholm", &tz) == FZN_TZ_ABSENT, "fixture: no zone where TZDIR points");
	setenv("ANDROID_TZDATA_ROOT", dir, 1);
	memset(&tz, 0, sizeof(tz));
	CHECK(fzn_tz_load("Europe/Stockholm", &tz) == FZN_TZ_OK && offset(&tz, 1736935200) == 3600,
	      "read from $ANDROID_TZDATA_ROOT/etc/tz/tzdata, as on Android 10 and later");
	fzn_tz_free(&tz);
	unsetenv("ANDROID_TZDATA_ROOT");
	setenv("TZDIR", sub, 1);
	setenv("TZ", "Europe/Stockholm", 1);
	memset(&tz, 0, sizeof(tz));
	CHECK(fzn_tz_load_host(&tz) == FZN_TZ_OK && offset(&tz, 1736935200) == 3600, "the host's zone loaded by name");
	fzn_tz_free(&tz);
	/* THE SYSTEM's TWO RECORDS, TZ unset: the link first, its name file
	 * after, each naming another zone here so either is told apart. */
	unsetenv("TZ");
	(void)snprintf(records[0], sizeof(records[0]), "%s/localtime", dir);
	(void)snprintf(records[1], sizeof(records[1]), "%s/timezone", dir);
	CHECK(symlink("/usr/share/zoneinfo/America/New_York", records[0]) == 0
	              && (f = fopen(records[1], "w")) != NULL && fputs("Asia/Kolkata\n", f) >= 0 && fclose(f) == 0,
	      "fixture: a link to New York and a name file saying Kolkata");
	CHECK(fzn_tz_host_name_at(records[0], records[1], name, sizeof(name)) && !strcmp(name, "America/New_York"),
	      "TZ unset: the zone the link names, first");
	CHECK(fzn_tz_host_name_at(records[1], records[1], name, sizeof(name)) && !strcmp(name, "Asia/Kolkata"),
	      "where there is no such link, the name file's");
	(void)snprintf(records[2], sizeof(records[2]), "%s/none", dir);
	CHECK(!fzn_tz_host_name_at(records[2], records[2], name, sizeof(name)), "and with neither, none: UTC");
	(void)unlink(records[0]);
	(void)unlink(records[1]);
	(void)unlink(path);
	(void)rmdir(sub);
	(void)snprintf(sub, sizeof(sub), "%s/etc", dir);
	(void)rmdir(sub);
	(void)rmdir(dir);
	free(zone[0]);
	free(zone[1]);
	if (kept_tz[0] || old_tz)
		setenv("TZ", kept_tz, 1);
	else
		unsetenv("TZ");
	if (old_dir)
		setenv("TZDIR", kept_dir, 1);
	else
		unsetenv("TZDIR");
}

/* THE DATE WHERE THE PERSON IS (fuzzypickles, inbox 20261206T2321Z): just
 * after midnight in Stockholm the UTC day is still yesterday, late in the
 * evening in New York it is already tomorrow; UTC by NULL; an instant
 * before 1970 rounded down a day. */
static void test_local_date(void)
{
	fzn_tz_t sto, nyc;
	int y = 0, m = 0, d = 0;

	CHECK(setenv("TZDIR", DIR, 1) == 0 && fzn_tz_load("Europe/Stockholm", &sto) == FZN_TZ_OK
	              && fzn_tz_load("America/New_York", &nyc) == FZN_TZ_OK,
	      "fixture: two zones");
	/* 2026-12-06T23:16Z: 00:16 on the 7th in Stockholm. */
	fzn_tz_local_date(&sto, 1796598960, &y, &m, &d);
	CHECK(y == 2026 && m == 12 && d == 7, "just after midnight in Stockholm was dated by the UTC day");
	fzn_tz_local_date(NULL, 1796598960, &y, &m, &d);
	CHECK(y == 2026 && m == 12 && d == 6, "the UTC date read wrong");
	/* 2026-12-07T03:30Z: 22:30 on the 6th in New York. */
	fzn_tz_local_date(&nyc, 1796614200, &y, &m, &d);
	CHECK(y == 2026 && m == 12 && d == 6, "late evening in New York was dated tomorrow");
	fzn_tz_local_date(NULL, -1, &y, &m, &d);
	CHECK(y == 1969 && m == 12 && d == 31, "the second before 1970 was not 1969-12-31");
	fzn_tz_free(&sto);
	fzn_tz_free(&nyc);
}

int main(void)
{
	test_host();
	test_zones();
	test_local_date();
	test_rule_matches_file();
	test_rules();
	test_names();
	test_mangled();
	if (failures) {
		fprintf(stderr, "tz_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("tz_test: all %d checks passed\n", checks);
	return 0;
}
