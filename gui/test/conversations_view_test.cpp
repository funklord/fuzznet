/*
 * conversations_view_test -- every conversation as a list, on a widget, sec
 * 1138, against a scripted node behind the ask callback: contacts and groups
 * under two headings, newest first, each with its newest line, who wrote it
 * and when, and its unread count; one with nothing said yet; choosing one
 * opens it by name or as @GROUP; each row's menu (sec 1144): a contact's
 * calls and location share, said as shared or not, a group's members and
 * call to everyone it can name; and a node that does not answer.
 */

#include "../conversations_view.h"
#include "../quiet_page.h"
#include "keyboard.h"
#include "../contrast.h"
#include "../later_lines.h"
#include "hebrew_node.h"
#include "shot.h"
#include "picture_node.h"
#include "../menu_exec.h"

#include <QAccessible>
#include <QApplication>
#include <QHeaderView>
#include <QKeyEvent>
#include <QTimer>
#include <QTemporaryDir>
#include <QFile>
#include <QElapsedTimer>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QMouseEvent>
#include <QTreeWidget>

#include <math.h>
#include <stdio.h>
#include <stdlib.h>

/* THE REFRESH'S BOUND, five seconds, and four times that under a sanitizer,
 * sec 2065: AddressSanitizer at -Og took 7.8 s on the NAS, and `make
 * sancheck` stopped there, running none of the tests after this one. Of the
 * process's CPU, not the wall's: at a load of 70 to 100 the ml350 took 5 to 6 s
 * by the clock for what the NAS did in 695 ms, and failed suites whose change
 * was elsewhere (2026-12-26). The wall's time is still printed. */
#if defined(__SANITIZE_ADDRESS__)
#define REFRESH_BOUND_MS 20000
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define REFRESH_BOUND_MS 20000
#endif
#endif
#ifndef REFRESH_BOUND_MS
#define REFRESH_BOUND_MS 5000
#endif
#include <string.h>
#include <time.h>

/* A FILE'S REFERENCE BUT FOR ITS SCHEME, its name holding U+202E. */
#define HIDING_REF                                                                                       \
	"0303030303030303030303030303030303030303030303030303030303030303/"                              \
	"0404040404040404040404040404040404040404040404040404040404040404/10%20report\xe2\x80\xae" "fdp.xbap"
/* A FILE'S TWO FIELDS, sec 2094. */
#define UNREAD_FIELDS                                                    \
	"0303030303030303030303030303030303030303030303030303030303030303/" \
	"0404040404040404040404040404040404040404040404040404040404040404"
static const char *stranger; /* who wrote the family's newest, by digits, in place of carol */
static int about_line; /* bob's newest: 1 a reaction, 2 a reply, 3 one taken back, 5 an edit,
                        * 6 a file whose name hides (sec 2089), 7 a reply with one, 8 a file
                        * whose size cannot be read (sec 2094), 9 a reply with one whose name is
                        * a path, 10 one with no name, 11 less than a reference */
static int checks, failures;

#define CHECK(cond, what)                                                                            \
	do {                                                                                         \
		checks++;                                                                            \
		if (!(cond)) {                                                                       \
			failures++;                                                                  \
			fprintf(stderr, "  FAIL conversations_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                                    \
	} while (0)

#define BOB "b0b0000000000000000000000000000000000000000000000000000000000001"
#define BOB_24 "b0b000000000000000000000000000000000000000000000"
#define DAN "da40000000000000000000000000000000000000000000000000000000000003"
#define FAMILY "f0f0000000000000000000000000000000000000000000000000000000000009"
#define SELF "5e1f000000000000000000000000000000000000000000000000000000000000"
/* 2023-11-14 23:46:40 UTC. */
#define NOW 1700005600u

static int silent, members_mode, called;
/* A LINE FROM DAN THAT MOVES HIS ROW UP, and the grants unread (sec 2024). */
static int dan_wrote, grants_unread, family_gone;
/* THE FAMILY GIVEN ANOTHER NAME by an admin elsewhere (sec 2142). */
static int family_renamed;
static char read_choice[8]; /* bob's own read-marks choice, "" none (sec 1274) */
static char typing_choice[8]; /* bob's own typing choice, "" none (sec 1813) */
/* THE SETTINGS' READS UNANSWERED (sec 2029), their writes still taken. */
static int settings_unread;
static int settings_written;
static char asked[512];
/* A SHARE HELD ON THIS DEVICE ALONE, `ok host` (sec 2028). */
static int share_host_only;

/* TWENTY THOUSAND CONTACTS, each with a conversation, sec 1496: every
 * listing paged a hundred at a time, as fuzznetd pages them. */
static int big;
/* A CONTACT AND A GROUP CALLED family, listed oldest first, sec 1496. */
static int twin;
#define BIG_N 20000u
#define BIG_PAGE 100u

static size_t big_page(const char *line, char *reply, size_t cap)
{
	size_t from = 0, at, n;
	const int newest = !strncmp(line, "list message newest", 19);
	const int unread = !strncmp(line, "list message unread", 19);
	const int contact = !strncmp(line, "list contact ", 13);

	if (!newest && !unread && !contact)
		return 0;
	if (sscanf(line + (contact ? 13 : 19), "%zu", &from) != 1)
		from = 0;
	at = contact ? (size_t)snprintf(reply, cap, "ok %u %zu", BIG_N, from)
	             : (size_t)snprintf(reply, cap, "ok %u %zu %u", BIG_N, from,
	                                from + BIG_PAGE > BIG_N ? BIG_N - (unsigned)from : BIG_PAGE);
	for (n = from; n < from + BIG_PAGE && n < BIG_N && at < cap; n++)
		at += contact ? (size_t)snprintf(reply + at, cap - at, " c%zu,%064zx", n, n + 1)
		      : newest ? (size_t)snprintf(reply + at, cap - at, " %064zx,%llu,in,-,text,hello", n + 1,
		                                  1700000000000ull + n * 1000ull)
		               : (size_t)snprintf(reply + at, cap - at, " %064zx,%u,0", n + 1, n % 7 ? 0u : 1u);
	at += (size_t)snprintf(reply + at, cap - at, "\n");
	return at;
}

static unsigned bob_fade;
/* DRAFTS AND MUTES, sec 1766: what waits to be sent to bob and how long dan's
 * is, and whether bob and the family are muted. */
/* THE FAMILY MUTED, three lines unread there and one that names this user, to
 * be told of (2) or not (1), sec 2156. */
static int family_named;
/* AND MUTED FOR A TIME, sec 2153: what is left of it, none once it ended. */
static int family_timed;
static unsigned family_left;
static char named_choice[8];
static int drafts_wait, drafts_blank, bob_muted, many_muted, bob_typing, family_typing;

/* WHO IS KEPT AT THE TOP AND WHO IS MARKED UNREAD, sec 2145: dan; and what was
 * asked to be. */
static int dan_pinned, dan_marked;
static bool dan_keeps;
static QStringList marks_asked;

/* BOB MUTED FOR A TIME, sec 2153: what is left of it, and for how long it was
 * asked. */
static unsigned bob_left, bob_for;

/* ON EVERY DEVICE OR ON THIS ONE ALONE, sec 2180: whether his mute is this
 * device's; heard here while the others are quiet; and a node of before, which
 * mutes on its own alone. */
/* DO NOT DISTURB, sec 2288: known, the seconds left of it or -1 for off, and bob let through. */
static int quiet_known, quiet_all = -1, bob_through;
static QString quiet_hours;
static int bob_here, bob_heard, no_mute_all;

/* DAN WAS ASKED AND HAS NOT ANSWERED (fuzzypickles' Android walk, item 5). */
static int dan_asked;

/* KEPT BY THE KEY, sec 2162: bob's, and `ghost` for one kept by the name of bob
 * beside it, or alone where two are called bob. */
static int drafts_keyed, two_bobs, drafts_let_go;
static int files_wait; /* sec 2320: two files for bob, or from 2 a list of none */

/* PUT AWAY, sec 2168: the keys, and what was asked. */
static QStringList put_away, away_asked;
static int no_away;

static size_t drafts_and_mutes(const char *line, char *reply, size_t cap)
{
	if (two_bobs && !strcmp(line, "list contact 0"))
		return (size_t)snprintf(reply, cap, "ok 2 0 bob," BOB " bob," DAN "\n");
	drafts_let_go += strstr(line, " draft chat/") && strncmp(line, "get ", 4) != 0;
	if (files_wait && !strcmp(line, "list draft 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 files/" BOB ",7,11\n");
	if (files_wait && !strcmp(line, "get draft files/" BOB " 0"))
		return (size_t)snprintf(reply, cap, files_wait > 1 ? "ok none\n" : "ok 7 11 0 [\"/a\",\"/b\"]\n");
	if (drafts_keyed && !strcmp(line, "list draft 0"))
		return (size_t)snprintf(reply, cap, "ok %d 0 chat/bob,7,5%s\n", two_bobs ? 1 : 2, two_bobs ? "" : " chat/" BOB ",7,3");
	if (drafts_keyed && !strcmp(line, "get draft chat/bob 0"))
		return (size_t)snprintf(reply, cap, "ok 7 5 0 ghost\n");
	if (drafts_keyed && !strcmp(line, "get draft chat/" BOB " 0"))
		return (size_t)snprintf(reply, cap, "ok 7 3 0 his\n");
	static const char MUTE_BOB[] = "setting host message/mute/" BOB_24;

	if (no_away && !strncmp(line, "list away", 9))
		return (size_t)snprintf(reply, cap, "malformed list WHAT\n");
	if (!strcmp(line, "list away 0")) {
		QString all = QStringLiteral("ok %1 0").arg(put_away.size());
		for (const QString &k : std::as_const(put_away))
			all += QLatin1Char(' ') + k.left(48);
		return (size_t)snprintf(reply, cap, "%s\n", qPrintable(all));
	}
	if (!strncmp(line, "set away ", 9) || !strncmp(line, "remove away ", 12)) {
		const bool on = line[0] == 's';
		const QString k = QString::fromUtf8(line + (on ? 9 : 12)).left(48);

		away_asked << QString::fromUtf8(line);
		put_away.removeAll(k);
		if (on)
			put_away << k;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (dan_asked && !strcmp(line, "list asked 0"))
		return (size_t)snprintf(reply, cap, "ok 1 %s,%s\n", DAN, dan_asked == 2 ? "1700000000" : "4102444800");

	if (quiet_known && !strncmp(line, "get quiet ", 10))
		return quiet_all >= 0 ? (size_t)snprintf(reply, cap, "ok hand %d 0 0 0 0 0 %d\n", quiet_all, bob_through)
		                      : (size_t)snprintf(reply, cap, "ok heard 0 0 0 0 0 0 %d\n", bob_through);
	if (quiet_known && !strncmp(line, "set mute 0000", 13)) {
		quiet_all = strstr(line, " for ") ? atoi(strstr(line, " for ") + 5) : 0;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (quiet_known && !strncmp(line, "remove mute 0000", 16)) {
		quiet_all = -1;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (quiet_known && !strcmp(line, "list through 0"))
		return bob_through ? (size_t)snprintf(reply, cap, "ok 1 0 %s\n", BOB_24) : (size_t)snprintf(reply, cap, "ok 0 0\n");
	if (quiet_known && !strcmp(line, "list mutes 0"))
		return (size_t)snprintf(reply, cap, "ok 0 0\n");
	if (quiet_known && quiet_all >= 0 && !strcmp(line, "list muted 0"))
		return bob_through ? (size_t)snprintf(reply, cap, "ok 1 0 %.48s\n", FAMILY)
		                   : (size_t)snprintf(reply, cap, "ok 2 0 %s %.48s\n", BOB_24, FAMILY);
	if (strstr(line, "setting host message/through/")) {
		bob_through = line[0] == 's';
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strncmp(line, "set setting host message/hours/", 31) || !strncmp(line, "remove setting host message/hours/", 34)) {
		quiet_hours = line[0] == 's' ? QString::fromUtf8(line + 31 + 49) : QString("gone");
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "list draft 0"))
		return (size_t)snprintf(reply, cap, drafts_wait ? "ok 3 0 chat/bob,7,12 chat/dan,8,4000 note/x,9,3\n"
		                                               : "ok 0 0\n");
	/* BLANK, sec 2079: bob's a line end and a space, dan's nothing. */
	if (drafts_blank && !strcmp(line, "get draft chat/bob 0"))
		return (size_t)snprintf(reply, cap, "ok 7 2 0 %%0a%%20\n");
	if (drafts_blank && !strcmp(line, "get draft chat/dan 0"))
		return (size_t)snprintf(reply, cap, "ok none\n");
	if (!strcmp(line, "get draft chat/bob 0"))
		return (size_t)snprintf(reply, cap, "ok 7 12 0 I'll%%20be%%20late\n");
	if (!strcmp(line, "get draft chat/dan 0"))
		return (size_t)snprintf(reply, cap, "ok 8 4000 0 long\n");
	/* EIGHTEEN MUTED, bob the last, in two pages: past what is asked for first. */
	if (many_muted && (!strcmp(line, "list muted 0") || !strcmp(line, "list muted 10"))) {
		const int from = atoi(line + 11);
		size_t n = (size_t)snprintf(reply, cap, "ok 18 %d", from);
		for (int k = from; k < (from ? 18 : 10); k++)
			n += k == 17 ? (size_t)snprintf(reply + n, cap - n, " %s", BOB_24)
			             : (size_t)snprintf(reply + n, cap - n, " %048d", k + 1);
		return n + (size_t)snprintf(reply + n, cap - n, "\n");
	}
	/* BOB TYPING, sec 1785. */
	if (!strcmp(line, "list typing groups 0"))
		return family_typing ? (size_t)snprintf(reply, cap, "ok 1 0 " FAMILY "\n") : (size_t)snprintf(reply, cap, "ok 0 0\n");
	if (!strcmp(line, "list typing 0"))
		return bob_typing ? (size_t)snprintf(reply, cap, "ok 1 0 " BOB "\n") : (size_t)snprintf(reply, cap, "ok 0 0\n");
	if (dan_keeps && !strncmp(line, "list message kept in ", 21))
		return (size_t)snprintf(reply, cap, "ok 2 0 11111111111111111111111111111111,in,5 22222222222222222222222222222222,out,4\n");
	if (!strcmp(line, "list pinned 0"))
		return dan_pinned ? (size_t)snprintf(reply, cap, "ok 1 0 %.48s\n", DAN) : (size_t)snprintf(reply, cap, "ok 0 0\n");
	if (!strcmp(line, "list marked 0"))
		return dan_marked ? (size_t)snprintf(reply, cap, "ok 1 0 %.48s\n", DAN) : (size_t)snprintf(reply, cap, "ok 0 0\n");
	{
		char want[160];
		int *flag[] = { &dan_pinned, &dan_marked };
		for (int k = 0; k < 2; k++) {
			snprintf(want, sizeof want, "setting host message/%s/%.48s", k ? "unread" : "pin", DAN);
			const size_t n = strlen(want);
			const bool set = !strncmp(line, "set ", 4) && !strncmp(line + 4, want, n) && !strcmp(line + 4 + n, " on");
			if (set || (!strncmp(line, "remove ", 7) && !strcmp(line + 7, want))) {
				*flag[k] = set;
				marks_asked << QString::fromUtf8(line).left(set ? 3 : 6) + (k ? " unread" : " pin");
				return (size_t)snprintf(reply, cap, "ok\n");
			}
		}
	}
	if (family_named) {
		if (family_timed && !strcmp(line, "list mutes 0"))
			return family_left ? (size_t)snprintf(reply, cap, "ok 1 0 %.48s,%u\n", FAMILY, family_left)
			                   : (size_t)snprintf(reply, cap, "ok 0 0\n");
		if (!strcmp(line, "list muted 0"))
			return (size_t)snprintf(reply, cap, "ok 1 0 %.48s\n", FAMILY);
		if (!strcmp(line, "list message unread"))
			return (size_t)snprintf(reply, cap, "ok 1 0 1 " FAMILY ",3,0\n");
		if (!strcmp(line, "list message named 0"))
			return (size_t)snprintf(reply, cap, "ok 1 0 " FAMILY ",%032d,1700005700000,%d\n", 7, family_named - 1);
		if (!strcmp(line, "get schema message/named"))
			return (size_t)snprintf(reply, cap, "ok message/named,flag,estate+host,0,0,on,,safe-lower,x\n");
		if (!strncmp(line, "get schema message/named/", 25))
			return (size_t)snprintf(reply, cap, "ok message/named/,flag,estate+host,0,0,,,safe-lower,x\n");
		if (!strncmp(line, "get setting here message/named/", 31) && named_choice[0])
			return (size_t)snprintf(reply, cap, "ok host 0 %s\n", named_choice);
		if (!strncmp(line, "get setting here message/named", 30))
			return (size_t)snprintf(reply, cap, "ok absent\n");
		if (sscanf(line, "set setting host message/named/%*[0-9a-f] %7s", named_choice) == 1)
			return (size_t)snprintf(reply, cap, "ok\n");
	}
	/* HOW LONG BOB'S LINES STAY, sec 2160, asked by his key. */
	if (strstr(line, " fade") && (!strncmp(line, "get message ", 12) || !strncmp(line, "set message ", 12))
	    && !strncmp(line + 12, BOB_24, 48)) {
		if (line[0] == 's')
			bob_fade = (unsigned)strtoul(strstr(line, " fade") + 5, nullptr, 10);
		return line[0] == 's' ? (size_t)snprintf(reply, cap, "ok\n") : (size_t)snprintf(reply, cap, "ok %u 0 0\n", bob_fade);
	}
	if (no_mute_all && (strstr(line, "muted-here") || !strncmp(line, "set mute ", 9) || !strncmp(line, "remove mute ", 12)))
		return (size_t)snprintf(reply, cap, "malformed list WHAT\n");
	if (!strcmp(line, "list muted-here 0"))
		return bob_here ? (size_t)snprintf(reply, cap, "ok 1 0 %s\n", BOB_24) : (size_t)snprintf(reply, cap, "ok 0 0\n");
	if (!strncmp(line, "set mute " BOB_24, 57) || !strncmp(line, "remove mute " BOB_24, 60)) {
		const bool set = line[0] == 's';
		bob_for = set && line[57] ? (unsigned)strtoul(line + 62, nullptr, 10) : 0u;
		bob_muted = set && !bob_for;
		bob_left = bob_for;
		bob_here = 0;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (bob_left && !strcmp(line, "list mutes 0"))
		return (size_t)snprintf(reply, cap, "ok 2 0 %s,%u %048d,0\n", BOB_24, bob_left, 7);
	if (!strncmp(line, "set ", 4) && !strncmp(line + 4, MUTE_BOB, sizeof MUTE_BOB - 1)
	    && sscanf(line + 4 + sizeof MUTE_BOB - 1, " until %*u for %u", &bob_for) == 1) {
		bob_left = bob_for;
		bob_here = 1;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "list muted 0"))
		return bob_muted ? (size_t)snprintf(reply, cap, "ok 1 0 %s\n", BOB_24) : (size_t)snprintf(reply, cap, "ok 0 0\n");
	if (!strncmp(line, "set ", 4) && !strncmp(line + 4, MUTE_BOB, sizeof MUTE_BOB - 1)
	    && !strcmp(line + 4 + sizeof MUTE_BOB - 1, " on")) {
		bob_muted = bob_here = 1;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strncmp(line, "remove ", 7) && !strcmp(line + 7, MUTE_BOB)) {
		bob_heard += !bob_here;
		bob_muted = bob_here = 0;
		bob_left = 0;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	return 0;
}

/* THE LAST CONVERSATION ASKED TO BE WRITTEN OUT (sec 1991). */
static char exported[600];

/* THE NODE'S ACTS AS THE VIEW ASKED THEM, by key; `node` below answers by the names those keys
 * have in `list contact`. */
static QByteArray by_key;
/* BOB RENAMED rob, and dan given his name. */
static int bobs_name_taken;

static QByteArray in_names(const char *line)
{
	static const char *const acts[] = { "remove message ", "grant stream location ", "revoke stream location ", "get group ",
		                             "add admin ", "remove admin ", "add member ", "remove member ", "remove group ",
		                             "list group " };
	QByteArray l(line);

	for (const char *a : acts)
		if (l.startsWith(a)) {
			if (!l.startsWith("get ") && !l.startsWith("list "))
				by_key = l;
			l.replace(FAMILY, "family");
			l.replace(BOB, bobs_name_taken ? "rob" : "bob");
			l.replace(DAN, bobs_name_taken ? "bob" : "dan");
		}
	return l;
}

/* WHAT WAITS FOR ITS TIME, of every conversation, sec 2186, and what was asked of it. */
static int later_waits;
static char last_later[300];
#define GONE_KEY "9999000000000000000000000000000000000000000000000000000000000009"

static size_t node(void *ctx, const char *asked_line, char *reply, size_t cap)
{
	const QByteArray named = in_names(asked_line);
	const char *line = named.constData();

	(void)ctx;
	if (silent)
		return 0;
	if (later_waits && !strcmp(line, "list message later 0"))
		return (size_t)snprintf(reply, cap, "ok 2 0 " GONE_KEY ",-,11111111111111111111111111111111,1700000000000,gone,0,1,are%%20you%%20there "
		                        BOB ",bob,22222222222222222222222222222222,4100000000000,waiting,0,1,happy%%20birthday\n");
	if (later_waits && (!strncmp(line, "remove message ", 15) || !strncmp(line, "set message ", 12)) && strstr(line, " later ")) {
		snprintf(last_later, sizeof last_later, "%s", asked_line);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (bobs_name_taken && !strcmp(line, "list contact 0"))
		return (size_t)snprintf(reply, cap, "ok 2 0 rob," BOB " bob," DAN "\n");
	if (bobs_name_taken && !strcmp(line, "get group family member 0"))
		return (size_t)snprintf(reply, cap, "ok 3 0 *" SELF " rob bob\n");
	if (bobs_name_taken && !strncmp(line, "remove m", 8))
		return (size_t)snprintf(reply, cap, "ok\n");
	if (const size_t said = drafts_and_mutes(line, reply, cap))
		return said;
	/* A CONVERSATION WRITTEN OUT, sec 1991: what the node writes, and its
	 * numbers. */
	if (!strncmp(line, "get message ", 12) && strstr(line, " export /")) {
		snprintf(exported, sizeof exported, "%s", line);
		FILE *f = fopen(strstr(line, " export /") + 8, "wbx");
		if (!f)
			return (size_t)snprintf(reply, cap, "error a file is there already\n");
		fputs("lines\n", f);
		fclose(f);
		return (size_t)snprintf(reply, cap, "ok 4 6\n");
	}
	if (twin && !strcmp(line, "list message newest"))
		return (size_t)snprintf(reply, cap,
		                        "ok 3 0 3 " DAN ",1700004600000,in,-,text,old " FAMILY
		                        ",1700005700000,in,carol,text,hi " BOB ",1700005800000,in,-,text,new\n");
	if (twin && !strcmp(line, "list message unread"))
		return (size_t)snprintf(reply, cap, "ok 3 0 3 " BOB ",2,0 " FAMILY ",3,0 " DAN ",1,0\n");
	/* TWO LINES TO BOB NOT DELIVERED, sent 20 and 5 minutes before the
	 * view's clock, and one to bob delivered (sec 1501). */
	if (twin && !strcmp(line, "list message 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 0 3 0 " BOB ",bob,%032d,out,sent,1700004800000,0,0,hi " BOB
		                        ",bob,%031d1,out,sent,1700005700000,0,0,hey " BOB
		                        ",bob,%031d2,out,delivered,1700004000000,0,0,old\n",
		                        0, 0, 0);
	if (twin && !strcmp(line, "list contact 0"))
		return (size_t)snprintf(reply, cap, "ok 2 0 bob," BOB " family," DAN ",suspended\n");
	if (big) {
		const size_t said = big_page(line, reply, cap);
		if (said)
			return said;
		if (!strcmp(line, "list group 0"))
			return (size_t)snprintf(reply, cap, "ok 0 0\n");
	}
	/* BOB'S LINE AT 23:50, CAROL'S FILE IN THE FAMILY AT 23:48, DAN NOTHING. */
	/* READ MARKS, sec 1274: the choice everywhere off, and bob's own as
	 * the menu set it -- "" when it follows. */
	if (settings_unread && (!strncmp(line, "get setting here message/", 25) || !strncmp(line, "get schema message/", 19)))
		return 0;
	if (!strncmp(line, "set setting host message/", 25) || !strncmp(line, "remove setting host message/", 28))
		settings_written++;
	if (!strcmp(line, "get schema message/read-marks"))
		return (size_t)snprintf(reply, cap, "ok message/read-marks,flag,estate+host,0,0,off,,safe-lower,x\n");
	if (!strncmp(line, "get schema message/read/", 24))
		return (size_t)snprintf(reply, cap, "ok message/read/,flag,estate+host,0,0,,,safe-lower,x\n");
	if (!strcmp(line, "get setting here message/read-marks"))
		return (size_t)snprintf(reply, cap, "ok absent\n");
	if (!strncmp(line, "get setting here message/read/" BOB_24, 30 + 48))
		return read_choice[0] ? (size_t)snprintf(reply, cap, "ok host 0 %s\n", read_choice)
		                      : (size_t)snprintf(reply, cap, "ok absent\n");
	if (!strncmp(line, "set setting host message/read/" BOB_24 " ", 30 + 48 + 1)) {
		snprintf(read_choice, sizeof read_choice, "%s", line + 30 + 48 + 1);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "remove setting host message/read/" BOB_24)) {
		read_choice[0] = '\0';
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	/* TYPING, sec 1813: on everywhere, as the registry's default, and
	 * bob's own as the menu set it. */
	if (!strcmp(line, "get schema message/typing"))
		return (size_t)snprintf(reply, cap, "ok message/typing,flag,estate+host,0,0,on,,safe-lower,x\n");
	if (!strncmp(line, "get schema message/typing/", 26))
		return (size_t)snprintf(reply, cap, "ok message/typing/,flag,estate+host,0,0,,,safe-lower,x\n");
	if (!strcmp(line, "get setting here message/typing"))
		return (size_t)snprintf(reply, cap, "ok absent\n");
	if (!strncmp(line, "get setting here message/typing/" BOB_24, 32 + 48))
		return typing_choice[0] ? (size_t)snprintf(reply, cap, "ok host 0 %s\n", typing_choice)
		                        : (size_t)snprintf(reply, cap, "ok absent\n");
	if (!strncmp(line, "set setting host message/typing/" BOB_24 " ", 32 + 48 + 1)) {
		snprintf(typing_choice, sizeof typing_choice, "%s", line + 32 + 48 + 1);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "remove setting host message/typing/" BOB_24)) {
		typing_choice[0] = '\0';
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	/* BOB'S NEWEST A FILE WITH WORDS, sec 2290. */
	if (!strcmp(line, "list message newest") && about_line >= 20)
		return (size_t)snprintf(reply, cap, "ok 1 0 1 " BOB ",1700005800000,in,-,file,%s%%0aus%%20at%%1b%%20the%%0alake \n",
		                        about_line == 20 ? "lake.jpg" : about_line == 21 ? "lake.webm" : "plan.pdf");
	/* BOB'S NEWEST A REACTION, OR A REPLY (sec 1282). */
	if (!strcmp(line, "list message newest") && about_line)
		return (size_t)snprintf(reply, cap,
		                        "ok 3 0 3 " BOB ",1700005800000,in,-,%s,%s " FAMILY
		                        ",1700005700000,in,carol,file,photo.jpg " DAN ",0,-,-,none,\n",
		                        about_line == 4 ? "unsent" : "text",
		                        about_line == 4 ? ""
		                        : about_line == 1 ? "fzn:react/00112233445566778899aabbccddeeff%20\xf0\x9f\x91\x8d"
		                        : about_line == 2 ? "fzn:reply/00112233445566778899aabbccddeeff%20on%20my%20way"
		                        : about_line == 5 ? "fzn:edit/00112233445566778899aabbccddeeff%20at%209%20then"
		                        : about_line == 6 ? "fzn:file/" HIDING_REF
		                        : about_line == 7 ? "fzn:reply/00112233445566778899aabbccddeeff%20fzn:file/" HIDING_REF
		                        : about_line == 8 ? "fzn:file/" UNREAD_FIELDS "/012%20bill.pdf"
		                        : about_line == 9 ? "fzn:reply/00112233445566778899aabbccddeeff%20fzn:file/" UNREAD_FIELDS
		                                            "/12%20../bill.pdf"
		                        : about_line == 10 ? "fzn:file/" UNREAD_FIELDS "/12"
		                        : about_line == 12 ? "fzn:poll/one%20Lunch%3f%0aPizza%0aSushi"
		                        : about_line == 13 ? "fzn:vote/00112233445566778899aabbccddeeff%202"
		                        : about_line == 14 ? "fzn:vote/00112233445566778899aabbccddeeff"
		                        : about_line == 15 ? "fzn:poll-end/00112233445566778899aabbccddeeff"
		                        : about_line == 16 ? "fzn:person/00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff%20Gil%20H"
		                        : about_line == 11 ? "fzn:file/0303030303030303/12%20bill.pdf"
		                                          : "fzn:react/00112233445566778899aabbccddeeff");
	/* DAN'S MISSED CALL AT 23:30, his newest (sec 1270). */
	if (!strcmp(line, "list message newest") && called)
		return (size_t)snprintf(reply, cap,
		                        "ok 3 0 3 " BOB ",1700005800000,in,-,text,see%%20you%%20at%%208 " FAMILY
		                        ",1700005700000,in,carol,file,photo.jpg " DAN ",1700004600000,in,-,call,2:1:0\n");
	/* A LINE FROM DAN, newer than bob's: dan's row above bob's (sec 2024). */
	if (!strcmp(line, "list message newest") && dan_wrote)
		return (size_t)snprintf(reply, cap,
		                        "ok 3 0 3 " BOB ",1700005800000,in,-,text,see%%20you%%20at%%208 " FAMILY
		                        ",1700005700000,in,carol,file,photo.jpg " DAN ",1700005900000,in,-,text,hi\n");
	if (!strcmp(line, "list message newest") && stranger)
		return (size_t)snprintf(reply, cap,
		                        "ok 3 0 3 " BOB ",1700005800000,in,-,text,see%%20you%%20at%%208 " FAMILY
		                        ",1700005700000,in,%s,text,line%%20three " DAN ",0,-,-,none,\n", stranger);
	if (!strcmp(line, "list message newest"))
		return (size_t)snprintf(reply, cap,
		                        "ok 3 0 3 " BOB ",1700005800000,in,-,text,see%%20you%%20at%%208 " FAMILY
		                        ",1700005700000,in,carol,file,photo.jpg " DAN ",0,-,-,none,\n");
	if (!strcmp(line, "list message unread"))
		return (size_t)snprintf(reply, cap, "ok 3 0 3 " BOB ",2,0 " FAMILY ",0,0 " DAN ",0,0\n");
	if (!strcmp(line, "list contact 0"))
		return (size_t)snprintf(reply, cap, "ok 3 0 bob," BOB " dan," DAN " eve,%064d\n", 0);
	if (!strncmp(line, "grant ", 6) || !strncmp(line, "revoke ", 7)) {
		strncat(asked, line, sizeof asked - strlen(asked) - 2);
		strcat(asked, "\n");
		return (size_t)snprintf(reply, cap, share_host_only ? "ok host\n" : "ok\n");
	}
	/* DAN SEES THIS USER'S LOCATION; BOB DOES NOT -- or the grants unread
	 * (sec 2024). */
	if (!strcmp(line, "list stream location granted 0") && grants_unread)
		return (size_t)snprintf(reply, cap, "error the grants are not to be read now\n");
	if (!strcmp(line, "list stream location granted 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 dan,0\n");
	if (!strcmp(line, "get identity"))
		return (size_t)snprintf(reply, cap, "ok " SELF " " SELF "\n");
	if (!strcmp(line, "get group family member 0")) {
		/* ONE MEMBER BUT THIS USER, or seventeen besides, sec 1232. */
		if (members_mode == 1)
			return (size_t)snprintf(reply, cap, "ok 1 0 *" SELF "\n");
		/* THIS USER NO ADMIN, bob one (sec 1246). */
		if (members_mode == 3)
			return (size_t)snprintf(reply, cap, "ok 3 0 " SELF " *bob dan\n");
		if (members_mode == 2) {
			size_t n = (size_t)snprintf(reply, cap, "ok 18 0 *" SELF);
			for (int k = 0; k < 17; k++)
				n += (size_t)snprintf(reply + n, cap - n, " m%d", k);
			return n + (size_t)snprintf(reply + n, cap - n, "\n");
		}
		return (size_t)snprintf(reply, cap, "ok 3 0 *" SELF " bob dan\n");
	}
	/* A GROUP'S MEMBERS CHANGED FROM THE MENU, sec 1246: bob's admin
	 * waiting on one more admin, dan removed, the group deleted here. */
	if (!strcmp(line, "add admin family bob") || !strcmp(line, "remove member family dan")
	    || !strcmp(line, "remove group family") || !strcmp(line, "remove message bob here all")
	    || !strcmp(line, "remove message @family here all") || !strcmp(line, "remove message dan here all")) {
		strncat(asked, line, sizeof asked - strlen(asked) - 2);
		strcat(asked, "\n");
		return (size_t)snprintf(reply, cap, !strcmp(line, "add admin family bob") ? "ok proposed 1 2\n" : "ok\n");
	}
	/* A GROUP MADE, sec 1483: its new id. */
	if (!strcmp(line, "add group gardeners")) {
		strncat(asked, line, sizeof asked - strlen(asked) - 2);
		strcat(asked, "\n");
		return (size_t)snprintf(reply, cap, "ok 6767676767676767676767676767676767676767676767676767676767676767\n");
	}
	if (!strcmp(line, "list group 0") && family_gone)
		return (size_t)snprintf(reply, cap, "ok 0 0\n");
	if (!strcmp(line, "list group 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 %s,3," FAMILY ",1\n", family_renamed ? "Sunday%20walk" : "family");
	return (size_t)snprintf(reply, cap, "error no such thing\n");
}

/* A ROW TOGGLED AS ANDROID TOGGLES IT for a screen reader's double tap, sec
 * 1423: through the row's accessible cell. 1 when there was such a cell. */
static bool toggle_row(QAbstractItemView *view, int row)
{
	QAccessibleInterface *iface = QAccessible::queryAccessibleInterface(view);
	QAccessibleTableInterface *table = iface ? iface->tableInterface() : nullptr;
	QAccessibleInterface *cell = table && row < table->rowCount() ? table->cellAt(row, 0) : nullptr;
	QAccessibleActionInterface *act = cell ? cell->actionInterface() : nullptr;

	if (!act || !act->actionNames().contains(QAccessibleActionInterface::toggleAction()))
		return false;
	act->doAction(QAccessibleActionInterface::toggleAction());
	QCoreApplication::processEvents();
	return true;
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	setenv("TZ", "UTC", 1);
	tzset();
	QApplication app(argc, argv);
	fzn_conversations_view v(node, nullptr);
	QString opened;

	v.set_now(NOW);
	v.on_open([&opened](const QString &to) { opened = to; });
	CHECK(v.refresh()
	              && v.shown()
	                         == QStringList({ "Contacts", "  bob -- see you at 8 -- 23:50 (2 unread)",
	                                          "  dan -- nothing said yet", "Groups",
	                                          "  family -- carol: a file: photo.jpg -- 23:48" }),
	      "the conversations were not shown under their headings, newest first, with their lines");
	dan_asked = 1;
	CHECK(v.refresh() && v.shown().value(2) == "  dan -- waiting for them to answer",
	      "a contact asked and not yet answering read as one who had said nothing");
	/* AND WHO NEVER DID, once their time is over, sec 2337. */
	dan_asked = 2;
	CHECK(v.refresh() && v.shown().value(2) == "  dan -- no answer came", qPrintable("one who never answered reads " + v.shown().value(2)));
	dan_asked = 0;
	(void)v.refresh();
	called = 1;
	CHECK(v.refresh() && v.shown().value(2) == "  dan -- Missed call -- 23:30",
	      "a missed call, a conversation's newest, was not shown as one, by when it rang");
	called = 0;
	CHECK(v.refresh(), "the list did not come back without the call");
	about_line = 1;
	CHECK(v.refresh() && v.shown().value(1) == "  bob -- reacted \xf0\x9f\x91\x8d -- 23:50 (2 unread)",
	      "a reaction, a conversation's newest, was shown as its reference");
	about_line = 2;
	CHECK(v.refresh() && v.shown().value(1) == "  bob -- on my way -- 23:50 (2 unread)",
	      "a reply, a conversation's newest, was not shown by its own words");
	about_line = 3;
	CHECK(v.refresh() && v.shown().value(1) == "  bob -- took back a reaction -- 23:50 (2 unread)",
	      "a reaction taken back was shown as its reference");
	about_line = 4;
	CHECK(v.refresh() && v.shown().value(1) == "  bob -- a line taken back -- 23:50 (2 unread)",
	      "a line taken back, a conversation's newest, was not said so (sec 1284)");
	about_line = 5;
	CHECK(v.refresh() && v.shown().value(1) == "  bob -- changed a line: at 9 then -- 23:50 (2 unread)",
	      "an edit, a conversation's newest, was shown as its reference (sec 1783)");
	/* A POLL AND WHAT IS SAID OF IT, sec 2272; and somebody introduced, sec 2284. */
	{
		static const char *const SAID[] = { "a poll: Lunch?", "voted in a poll", "took back a vote", "ended a poll", "introduced Gil H" };

		for (int i = 0; i < 5; i++) {
			about_line = 12 + i;
			CHECK(v.refresh() && v.shown().value(1) == QStringLiteral("  bob -- %1 -- 23:50 (2 unread)").arg(SAID[i]),
			      qPrintable("of a poll or somebody introduced, a conversation's newest, was said: " + v.shown().value(1)));
		}
	}
	/* A FILE WITH WORDS, sec 2290: what it is, and them, on the one row. */
	{
		static const char *const SAID[] = { "a photo", "a video", "a file, plan.pdf" };

		for (int i = 0; i < 3; i++) {
			about_line = 20 + i;
			CHECK(v.refresh() && v.shown().value(1) == QStringLiteral("  bob -- %1: us at^[ the lake -- 23:50 (2 unread)").arg(SAID[i]),
			      qPrintable("a file's words are not in the list, or not as words: " + v.shown().value(1)));
		}
	}
	/* A FILE NOT TO BE HAD, sec 2089 (fuzzypickles, taking 4cd065f7): its
	 * name holds U+202E, so its reference is refused (sec 2071) and came as
	 * words -- shown as the raw `fzn:file/...`. Said so, in a reply too, and
	 * in the host's words where it gives them. */
	about_line = 6;
	CHECK(v.refresh()
	              && v.shown().value(1)
	                         == "  bob -- a file, not to be had: its name holds signs that do not show -- 23:50 (2 unread)",
	      "a file refused for a name that hides was shown as its reference in the list");
	about_line = 7;
	CHECK(v.refresh()
	              && v.shown().value(1)
	                         == "  bob -- a file, not to be had: its name holds signs that do not show -- 23:50 (2 unread)",
	      "a reply with a file refused for a name that hides was shown as its reference in the list");
	{
		QString given;
		v.set_hidden_file_words([&given](fzn_hidden_file_why_t why, const QString &name, quint64 size) {
			given = QStringLiteral("%1 %2 %3").arg(int(why)).arg(name).arg(size);
			return QStringLiteral("held back: %1").arg(name);
		});
		about_line = 6;
		CHECK(v.refresh() && v.shown().value(1) == "  bob -- held back: report<U+202E>fdp.xbap -- 23:50 (2 unread)"
		              && given == "0 report<U+202E>fdp.xbap 10",
		      "a host's words for a file not to be had were not shown in the list, or not given why, its name and size");
		/* REFUSED FOR ANYTHING ELSE, sec 2094 (fuzzypickles): the host told it
		 * cannot be read, with no name or size. */
		for (int line : { 8, 9, 10 }) {
			about_line = line;
			given.clear();
			CHECK(v.refresh() && v.shown().value(1) == "  bob -- held back:  -- 23:50 (2 unread)" && given == "1  0",
			      "a host was not told a file in the list refused for its size or name cannot be read");
		}
		v.set_hidden_file_words(nullptr);
	}
	/* AND IN FUZZNET'S WORDS: a leading zero, a path in a reply, no name -- each
	 * was its raw `fzn:file/...`; less than the two fields is somebody's words. */
	for (int line : { 8, 9, 10 }) {
		about_line = line;
		CHECK(v.refresh()
		              && v.shown().value(1)
		                         == "  bob -- a file, not to be had: what it says of the file cannot be read -- 23:50 (2 unread)",
		      "a file refused for its size or name was shown as its reference in the list");
	}
	about_line = 11;
	CHECK(v.refresh() && v.shown().value(1) == "  bob -- fzn:file/0303030303030303/12 bill.pdf -- 23:50 (2 unread)",
	      "less than a file's two fields was not shown as written");
	about_line = 0;
	/* WHAT WAITS TO BE SENT, sec 1766, before what was last said: its words, or
	 * that there is one where it is long; a note's draft is none of these. */
	drafts_wait = 1;
	CHECK(v.refresh() && v.shown().value(1) == "  bob -- Draft: I'll be late -- 23:50 (2 unread)"
	              && v.shown().value(2) == "  dan -- Draft",
	      "a conversation did not say what waits there to be sent");
	if (qEnvironmentVariableIsSet("FZN_SHOT_DIR")) {
		fzn_conversations_view looked(node, nullptr);
		bob_muted = 1;
		looked.set_now(NOW);
		(void)looked.refresh();
		fzn_test_shot(&looked, "conversations_drafts");
		bob_muted = 0;
	}
	/* BOB TYPING, sec 1785, before the draft and the line; and not once he is
	 * not. */
	bob_typing = 1;
	CHECK(v.refresh() && v.shown().value(1) == "  bob -- typing... -- 23:50 (2 unread)"
	              && v.shown().value(2) == "  dan -- Draft",
	      "bob typing was not said on his row, or said on another");
	bob_typing = 0;
	/* SOMEBODY TYPING IN family, sec 1796: said on the group's row. */
	family_typing = 1;
	CHECK(v.refresh() && v.shown().value(4) == "  family -- typing... -- 23:48"
	              && !v.shown().value(1).contains("typing"),
	      "somebody typing in family was not said on its row, or said on another");
	family_typing = 0;
	/* A DRAFT OF NOTHING, sec 2079: listed, but no words wait there, and
	 * the row says what was last said, not "Draft:". */
	drafts_blank = 1;
	CHECK(v.refresh() && v.shown().value(1) == "  bob -- see you at 8 -- 23:50 (2 unread)"
	              && !v.shown().value(2).contains("Draft"),
	      "an empty draft was shown as one");
	drafts_blank = 0;
	drafts_wait = 0;
	/* FILES CHOSEN AND NOT SENT, sec 2320, as words are. */
	files_wait = 1;
	CHECK(v.refresh() && v.shown().value(1) == "  bob -- Draft: 2 file(s) -- 23:50 (2 unread)", "files that wait to be sent were not said on their row");
	files_wait = 2;
	CHECK(v.refresh() && !v.shown().value(1).contains("Draft"), "no files were said to wait");
	files_wait = 0;
	drafts_keyed = 1;
	CHECK(v.refresh() && v.shown().value(1) == "  bob -- Draft: his -- 23:50 (2 unread)",
	      "a draft kept by the key was not on its row");
	two_bobs = 1;
	CHECK(v.refresh() && !v.shown().join("|").contains("ghost") && !v.shown().join("|").contains("Draft"),
	      "a draft kept by a name two have was shown as one of theirs");
	two_bobs = 0;
	drafts_keyed = 0;
	CHECK(v.refresh() && v.shown().value(1) == "  bob -- see you at 8 -- 23:50 (2 unread)",
	      "a draft sent or let go was still shown");
	/* MUTED, sec 1766: from the row's menu, counted on its row and asking for
	 * nobody's attention; and taken back. */
	CHECK(v.unread_total() == 2 && !v.muted("bob") && v.actions(0, 0).contains("Mute: until I unmute it")
	              && !v.actions(0, 0).contains("Unmute") && v.actions(1, 0).contains("Mute: for a week")
	              && v.act(0, 0, "Mute") && bob_muted && v.muted("bob") && !v.muted("@family")
	              && v.unread_total() == 0 && v.shown().value(1).contains("(2 unread)")
	              && v.status() == "bob is muted on all your devices." && !bob_here,
	      "a conversation muted still asked for attention, or lost its count");
	CHECK(v.actions(0, 0).contains("Unmute") && v.act(0, 0, "Unmute") && !bob_muted && v.unread_total() == 2,
	      "a conversation was not unmuted");
	/* NAMED IN A MUTED GROUP, sec 2156: said on the row, and of what asks for
	 * attention where this user is told; its menu has the choice, a contact's
	 * has none. */
	family_named = 2;
	CHECK(v.refresh() && v.muted("@family") && v.named("@family") && !v.named("bob") && v.unread_total() == 1
	              && v.shown().join('|').contains("(@3 unread)"),
	      qPrintable("a line naming this user in a muted group was not told: " + v.shown().join('|')));
	CHECK(v.actions(1, 0).contains("When named: As everywhere (on) *") && !v.actions(0, 0).join('|').contains("When named")
	              && v.act(1, 0, "When named: Don't tell me when muted") && !strcmp(named_choice, "off")
	              && v.status() == "You are not told when you are named in @family while it is muted.",
	      qPrintable("whether to be told in a muted group could not be chosen: " + v.actions(1, 0).join('|') + v.status()));
	family_named = 1;
	CHECK(v.refresh() && !v.named("@family") && v.unread_total() == 0 && v.shown().join('|').contains("(@3 unread)"),
	      "a line naming this user was told against their choice, or left off the row");
	if (qEnvironmentVariableIsSet("FZN_SHOT_DIR"))
		fzn_test_shot(&v, "conversations_named");
	/* MUTED FOR A TIME, sec 2153, only the line that names this user counts; the
	 * mute ended, the group's three do, with nothing said to the view. */
	family_timed = 1;
	for (int told = 1; told <= 2; told++) {
		family_named = told;
		family_left = 1;
		CHECK(v.refresh() && v.muted("@family") && v.unread_total() == (told == 2 ? 1u : 0u)
		              && v.shown().join('|').contains("{muted until"),
		      qPrintable("a line naming this user in a group muted for a time was counted wrongly: " + v.shown().join('|')));
		family_left = 0;
		QElapsedTimer ends;
		ends.start();
		while (v.muted("@family") && ends.elapsed() < 20000)
			QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
		CHECK(!v.muted("@family") && v.unread_total() == 3 && v.shown().join('|').contains("(@3 unread)"),
		      qPrintable("a mute that ended left out what it had kept quiet: " + v.shown().join('|')));
	}
	family_timed = 0;
	family_named = 0;
	CHECK(v.refresh() && v.unread_total() == 2, "the list did not come back as it was");
	/* FOR A TIME, sec 2153: each asked for its seconds, its end on a whole
	 * minute, and said until when, by the clock within a day and by the day past
	 * it. NOW is 23:46:40, so the morning is the next one; at 01:00 it is that
	 * day's. */
	{
		static const struct {
			const char *action;
			unsigned now, s;
			const char *until;
		} mutes[] = {
			{ "Mute: for an hour", NOW, 3600u + 20u, "00:47" },
			{ "Mute: for eight hours", NOW, 8u * 3600u + 20u, "07:47" },
			{ "Mute: until eight in the morning", NOW, 8u * 3600u + 800u, "08:00" },
			{ "Mute: until eight in the morning", NOW + 4400u, 7u * 3600u, "08:00" },
			{ "Mute: until eight in the morning", NOW + 4400u + 4u * 3600u, 27u * 3600u, "Thu 16 Nov" },
			{ "Mute: for a week", NOW, 7u * 86400u + 20u, "Tue 21 Nov" },
		};

		for (const auto &m : mutes) {
			v.set_now(m.now);
			CHECK(v.actions(0, 0).contains(m.action) && v.act(0, 0, m.action) && bob_for == m.s && v.muted("bob")
			              && v.unread_total() == 0 && v.actions(0, 0).contains("Unmute")
			              && v.status() == QStringLiteral("bob is muted until %1 on all your devices.").arg(m.until)
			              && v.shown().value(1).endsWith(QStringLiteral("{muted until %1}").arg(m.until)),
			      m.action);
			CHECK(v.act(0, 0, "Unmute") && !v.muted("bob") && v.unread_total() == 2, "a mute for a time was not lifted");
		}
		v.set_now(NOW);
		/* ON THIS DEVICE ALONE, sec 2180, and said on the row; muted on all of them,
		 * heard on this one; and of a node of before, on its own, which is said. */
		CHECK(v.actions(0, 0).contains("Mute: On this device only: for an hour") && v.act(0, 0, "Mute: On this device only: for an hour")
		              && bob_here && bob_for == 3620u && v.muted("bob") && v.shown().value(1).endsWith("{muted here until 00:47}")
		              && v.status() == "bob is muted here until 00:47." && !v.actions(0, 0).contains("Unmute on this device only")
		              && v.act(0, 0, "Unmute") && !v.muted("bob"),
		      qPrintable("a mute of this device alone was not made or not said: " + v.status() + v.shown().value(1)));
		CHECK(v.act(0, 0, "Mute: On this device only: until I unmute it") && bob_here && v.shown().value(1).endsWith("{muted here}")
		              && v.status() == "bob is muted on this device only." && v.act(0, 0, "Unmute"),
		      qPrintable("a mute for good of this device alone was not made or not said: " + v.status()));
		bob_heard = 0;
		CHECK(v.act(0, 0, "Mute") && v.shown().value(1).endsWith("{muted}") && v.act(0, 0, "Unmute on this device only")
		              && bob_heard == 1 && v.status() == "bob is not muted on this device.",
		      qPrintable("one muted on every device was not heard on this one alone: " + v.status()));
		no_mute_all = 1;
		CHECK(v.act(0, 0, "Mute") && bob_here && v.muted("bob") && v.status() == "bob is muted on this device only."
		              && v.act(0, 0, "Unmute") && !v.muted("bob"),
		      qPrintable("of a node of before, a mute was not said to be of its own device: " + v.status()));
		no_mute_all = 0;
		/* DO NOT DISTURB, sec 2288: a node that knows nothing of it is offered none; kept quiet, it
		 * is said over the list with the way out, its rows say nothing of it, and a host is told
		 * that each is not to be heard, but one let through. */
		CHECK(!v.open_quiet() && !v.quiet() && !v.actions(0, 0).contains("When it is quiet..."),
		      "do not disturb was offered of a node that has none");
		quiet_known = 1;
		CHECK(v.refresh() && !v.quiet() && v.actions(0, 0).contains("When it is quiet...") && v.quiet_page()->strip_words().isEmpty(),
		      "do not disturb was not offered, or was said to hold");
		CHECK(v.open_quiet() && v.quiet_page()->said() == "Do not disturb is off." && v.quiet_page()->turn(true, 3600u) && v.quiet()
		              && v.muted("bob") && v.muted("@family") && v.unread_total() == 2
		              && v.quiet_page()->said() == "Do not disturb until 00:47.",
		      qPrintable("everybody was not kept quiet: " + v.quiet_page()->said()));
		v.quiet_page()->close_it();
		CHECK(v.quiet_page()->strip_words() == "Do not disturb until 00:47." && !v.shown().value(1).contains("quiet"),
		      qPrintable("do not disturb was not said over the list: " + v.quiet_page()->strip_words()));
		CHECK(v.act(0, 0, "When it is quiet...") && v.quiet_page()->said() == "When bob is quiet" && v.quiet_page()->let_through(true)
		              && !v.muted("bob") && v.muted("@family") && v.quiet_page()->said() == "bob is heard though everybody is quiet.",
		      qPrintable("bob was not let through: " + v.quiet_page()->said()));
		/* HOURS BEING CHOSEN stand, sec 2297, as whether it is let through is said. */
		v.quiet_page()->choose_hours(true, QTime(21, 0), QTime(5, 0), 0x3u);
		CHECK(v.quiet_page()->let_through(true) && v.quiet_page()->hours_on(), "the hours being chosen were thrown away");
		v.quiet_page()->close_it();
		CHECK(v.open_quiet() && v.quiet_page()->through() == "Heard all the same: bob.",
		      qPrintable("who is let through was not said: " + v.quiet_page()->through()));
		v.quiet_page()->choose_hours(true, QTime(22, 30), QTime(6, 0), 0u);
		CHECK(!v.quiet_page()->set_hours() && quiet_hours.isEmpty(), "hours of no day were set");
		v.quiet_page()->choose_hours(true, QTime(22, 30), QTime(6, 0), 0x1fu);
		CHECK(v.quiet_page()->set_hours() && quiet_hours == "22:30-06:00 mtwtf--",
		      qPrintable("the hours were not set as chosen: " + quiet_hours));
		v.quiet_page()->choose_hours(false, QTime(22, 30), QTime(6, 0), 0x1fu);
		CHECK(v.quiet_page()->set_hours() && quiet_hours == "gone" && v.quiet_page()->said() == "No hours of each day, on any of your devices.",
		      qPrintable("the hours were not taken away, or not said so: " + v.quiet_page()->said()));
		/* A SMALL SCREEN ON ITS SIDE, sec 2297: what does not fit is scrolled to. */
		CHECK(v.quiet_page()->minimumSizeHint().height() < 200,
		      qPrintable(QString("the page asks for %1 px of height").arg(v.quiet_page()->minimumSizeHint().height())));
		/* A CHAT'S OWN HOURS that began meanwhile, looked for each minute. */
		CHECK(!v.hours_turned(), "the list was read anew with nothing begun");
		bob_through = !bob_through;
		CHECK(v.hours_turned() && !v.hours_turned(), "one kept quiet since was not seen, or is seen again");
		bob_through = !bob_through;
		(void)v.hours_turned();
		CHECK(v.quiet_page()->turn(false, 0u) && !v.quiet() && !v.muted("@family"), "do not disturb was not turned off");
		v.quiet_page()->close_it();
		/* ENDED BY ITSELF, with nothing else said. */
		quiet_all = 1;
		CHECK(v.refresh() && v.quiet(), "a second left of it was none");
		quiet_all = -1;
		{
			QElapsedTimer over;
			over.start();
			while (v.quiet() && over.elapsed() < 20000)
				QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
			CHECK(!v.quiet() && v.quiet_page()->strip_words().isEmpty(), "do not disturb that ended was still said");
		}
		quiet_known = bob_through = 0;
		(void)v.refresh();
		/* ENDED BY ITSELF: asked again as it does, with nothing else said. */
		bob_left = 1;
		CHECK(v.refresh() && v.muted("bob"), "a mute with a second left was none");
		bob_left = 0;
		QElapsedTimer ends;
		ends.start();
		while (v.muted("bob") && ends.elapsed() < 5000)
			QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
		CHECK(!v.muted("bob") && v.unread_total() == 2, "a mute that ended was still shown");
		if (qEnvironmentVariableIsSet("FZN_SHOT_DIR")) {
			fzn_conversations_view looked(node, nullptr);
			bob_left = 8u * 3600u;
			looked.set_now(NOW);
			(void)looked.refresh();
			fzn_test_shot(&looked, "conversations_muted_until");
			bob_left = 0;
		}
	}
	/* KEPT AT THE TOP, sec 2145: dan, whose line is the older, stands first
	 * until taken down; and MARKED UNREAD by hand: a dot, one more to come back
	 * to, gone as the conversation is opened and asked for nothing else. */
	CHECK(v.shown().value(1).startsWith("  bob") && v.actions(0, 1).contains("Pin to the top") && v.act(0, 1, "Pin to the top")
	              && dan_pinned && v.shown().value(1).startsWith("  dan") && v.shown().value(1).endsWith("{pinned}")
	              && v.status() == "dan stays at the top on all your devices.",
	      "a conversation kept at the top did not stand first, or did not say why");
	CHECK(v.actions(0, 0).contains("Mark unread") && !v.actions(0, 1).contains("Mark unread")
	              && v.act(0, 0, "Mark unread") && dan_marked && v.unread_total() == 3
	              && v.shown().value(1).contains(QStringLiteral(" (\u25cf unread)"))
	              && v.actions(0, 0).contains("Remove the unread mark"),
	      "a conversation marked unread was not shown so, or one unread already was offered the mark");
	if (qEnvironmentVariableIsSet("FZN_SHOT_DIR")) {
		fzn_conversations_view looked(node, nullptr);
		looked.set_now(NOW);
		(void)looked.refresh();
		looked.find_named("a");
		fzn_test_shot(&looked, "conversations_marked");
	}
	marks_asked.clear();
	CHECK(v.open(0, 0) && opened == "dan" && marks_asked == QStringList({ "remove unread" }) && v.unread_total() == 2
	              && !v.shown().value(1).contains("unread"),
	      "the mark was not let go as the conversation was opened");
	marks_asked.clear();
	CHECK(v.open(0, 0) && marks_asked.isEmpty(), "opening one with no mark wrote to the node");
	CHECK(v.act(0, 0, "Unpin from the top") && !dan_pinned && v.shown().value(1).startsWith("  bob"),
	      "a conversation taken down stayed at the top");
	/* PART OF A NAME, sec 2145: not offered over a few; typed, it leaves those
	 * so named, kept through a refresh; one nobody has said so. */
	{
		QLineEdit *named = nullptr;

		for (QLineEdit *e : v.findChildren<QLineEdit *>())
			if (e->accessibleName() == "Find a conversation by name")
				named = e;
		CHECK(named && named->isHidden(), "a line to find a name stood over a short list");
		v.find_named("DA");
		CHECK(v.shown().join("|").contains("  dan") && !v.shown().join("|").contains("  bob") && v.refresh()
		              && !v.shown().join("|").contains("  bob") && named && !named->isHidden(),
		      "part of a name did not leave those so named, or a refresh brought the rest back");
		opened.clear();
		if (named)
			Q_EMIT named->returnPressed();
		CHECK(opened == "dan", "Enter did not open the one left");
		v.find_named("zebra");
		CHECK(v.shown().size() == 2 && v.status() == "No conversation here has that in its name.",
		      "a name nobody has was not said so");
		v.find_named("");
		CHECK(v.shown().value(1).startsWith("  bob") && named && named->isHidden(), "the whole list did not come back");
	}
	/* PUT AWAY, sec 2168: out of the list and of what is unread, under a row at
	 * its end that opens them, by a tap, a screen reader or a found name; back
	 * by its menu, or when the node has it no longer away. */
	{
		QTreeWidget *tree = v.findChild<QTreeWidget *>();
		const QStringList whole = v.shown();
		const size_t unread = v.unread_total();

		for (int flat = 0; flat < 2; flat++) {
			v.set_layout(flat);
			away_asked.clear();
			CHECK(!v.shown().join("|").contains("Put away") && v.actions(0, 0).contains("Put away")
			              && !v.actions(0, 0).contains("Bring back"),
			      "a row stood for those put away with none, or none was offered");
			CHECK(v.act(0, 0, "Put away") && away_asked == QStringList({ "set away " BOB })
			              && v.shown().last() == "Put away (1) (2 unread)" && !v.shown().join("|").contains("  bob")
			              && !v.away_shown() && v.unread_total() == 0 && unread == 2
			              && v.status() == "bob is put away on all your devices, until somebody else says something in it.",
			      flat ? "on a phone: put away, it was not folded at the list's end" : "put away, it was not folded at the list's end");
			/* ON SCREEN, where Qt unfolds what is made current. */
			v.show();
			QCoreApplication::processEvents();
			CHECK(v.select("bob", false) && !v.away_shown() && v.chosen() == "bob",
			      "a conversation opened directly was not found put away, or unfolded them all");
			CHECK(!v.open(0, 5) && v.act(2, 0, "Mute") && v.muted("bob") && v.act(2, 0, "Unmute"), "the one put away had no menu");
			v.hide();
			QTreeWidgetItem *head = tree->topLevelItem(tree->topLevelItemCount() - 1);
			opened.clear();
			Q_EMIT tree->itemClicked(head, 0);
			CHECK(v.away_shown() && opened.isEmpty() && v.shown().last().startsWith("  bob"), "a tap did not show those put away");
			CHECK(v.refresh() && v.away_shown(), "a refresh folded what was shown");
			if (qEnvironmentVariableIsSet("FZN_SHOT_DIR"))
				fzn_test_shot(&v, flat ? "conversations_away_phone" : "conversations_away");
			CHECK(v.open(2, 0) && opened == "bob", "one put away was not opened");
			/* BY ITS ARROW, and folded still after a refresh. */
			tree->topLevelItem(tree->topLevelItemCount() - 1)->setExpanded(false);
			CHECK(!v.away_shown() && v.refresh() && !v.away_shown(), "folded by its arrow, a refresh showed them again");
			/* A NAME LOOKED FOR is found there, and Enter opens it. */
			opened.clear();
			v.find_named("bo");
			for (QLineEdit *e : v.findChildren<QLineEdit *>())
				if (e->accessibleName() == "Find a conversation by name")
					Q_EMIT e->returnPressed();
			CHECK(v.shown().last().startsWith("  bob") && v.status().isEmpty() && opened == "bob",
			      "a name looked for was not found among those put away");
			v.find_named("");
			CHECK(!v.away_shown(), "those put away stayed shown once nothing was looked for");
			away_asked.clear();
			CHECK(v.actions(2, 0).contains("Bring back") && v.act(2, 0, "Bring back")
			              && away_asked == QStringList({ QStringLiteral("remove away ") + BOB_24 })
			              && !v.shown().join("|").contains("Put away") && v.unread_total() == unread
			              && v.status() == "bob is back in the list on all your devices.",
			      "one brought back was not in the list again");
		}
		v.set_layout(0);
		CHECK(v.shown() == whole, "the list was not as it had been");
		/* A SCREEN READER'S TAPS, one after another. */
		put_away << QString(DAN).left(48) << BOB_24;
		CHECK(v.refresh() && v.shown().last() == "Put away (2) (2 unread)", "put away on another device, they were not here");
		v.set_layout(1);
		const int at = tree->topLevelItemCount() - 1;
		for (int k = 0; k < 2; k++) {
			opened.clear();
			CHECK(toggle_row(tree, at) && v.away_shown() == (k == 0) && opened.isEmpty(),
			      k ? "a screen reader's second tap did not fold them" : "a screen reader's tap did not show them");
		}
		bob_muted = 1;
		CHECK(v.act(2, 0, "Bring back") && v.act(0, 0, "Put away")
		              && v.status().endsWith("It is muted here, so it stays there whatever is said in it."),
		      "one muted was not said to stay there");
		bob_muted = 0;
		put_away.clear();
		v.set_layout(0);
		/* A MUTED GROUP comes back by a line that names this user, as the node has
		 * it no longer away; told as it is put away, by their choice for it. Back,
		 * the line that names them asks for attention, and away nothing does. */
		family_named = 2;
		named_choice[0] = '\0';
		CHECK(v.refresh() && v.act(1, 0, "Put away") && v.unread_total() == 0 && v.shown().last() == "Put away (1) (3 unread)"
		              && v.status() == "@family is put away on all your devices. It is muted here, so it stays there unless a line names you.",
		      qPrintable("a muted group put away was not said to come back when they are named: " + v.status()));
		put_away.clear();
		CHECK(v.refresh() && !v.shown().join("|").contains("Put away") && v.unread_total() == 1,
		      "a group brought back by a line naming this user did not ask for attention");
		snprintf(named_choice, sizeof named_choice, "off");
		CHECK(v.act(1, 0, "Put away") && v.status().endsWith("It is muted here, so it stays there whatever is said in it."),
		      "one not told of their name was said to be");
		named_choice[0] = '\0';
		family_named = 0;
		put_away.clear();
		/* MARKED UNREAD BY HAND and away: one more under that row, and nothing asks for
		 * attention. */
		CHECK(v.refresh() && v.act(0, 1, "Mark unread") && v.unread_total() == 3 && v.act(0, 1, "Put away") && v.unread_total() == 2
		              && v.shown().last() == "Put away (1) (1 unread)",
		      qPrintable("one marked unread and put away was not counted under the row alone: " + v.shown().join('|')));
		dan_marked = 0;
		put_away.clear();
		no_away = 1;
		CHECK(v.refresh() && !v.actions(0, 0).contains("Put away"), "putting away was offered of a node that cannot");
		no_away = 0;
		v.set_layout(-1);
		(void)v.refresh();
		opened.clear();
	}
	/* THE ANSWER SAID TO A SCREEN READER, once it has settled on the line
	 * (qtkit_announce_changes; fuzzypickles' a11y walk). */
	{
		QElapsedTimer waited;

		v.resize(1024, 768);
		v.show();
		QCoreApplication::processEvents();
		fzn_test_heard().clear();
		CHECK(v.act(0, 0, "Mute"), "bob was not muted again");
		waited.start();
		while (!fzn_test_heard().contains("bob is muted on all your devices.") && waited.elapsed() < 3000)
			QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
		CHECK(fzn_test_heard() == QStringList({ "bob is muted on all your devices." }),
		      "the answer to muting bob was not said to a screen reader, or said more than once");
		(void)v.act(0, 0, "Unmute");
		v.hide();
	}
	many_muted = 1;
	CHECK(v.refresh() && v.muted("bob") && !v.muted("dan"), "the eighteenth conversation muted was not muted");
	many_muted = 0;
	CHECK(v.refresh() && !v.muted("bob"), "the list did not come back unmuted");
	CHECK(v.open(0, 0) && opened == "bob", "a contact's conversation was not opened by its name");
	/* AND BY A SCREEN READER, sec 1423: its double tap only selects, and
	 * opens the conversation as activation does. */
	{
		QTreeWidget *tree = v.findChild<QTreeWidget *>();

		opened.clear();
		for (int r = 0; tree && opened.isEmpty() && r < 8; r++)
			if (!toggle_row(tree, r))
				break;
		CHECK(opened == "bob", "a conversation toggled as a screen reader toggles it was not opened");
		/* AND NOT BY A KEY MOVING PAST IT: Down walked the list opening
		 * each row it reached, as if a screen reader had chosen it --
		 * a cell widened to its row looked like a tap (fuzzypickles'
		 * a11y walk). */
		opened.clear();
		v.resize(1024, 768);
		v.show();
		tree->setFocus();
		tree->setCurrentItem(tree->topLevelItem(0)->child(0));
		QCoreApplication::processEvents();
		opened.clear();
		for (int k = 0; k < 2; k++) {
			QKeyEvent down(QEvent::KeyPress, Qt::Key_Down, Qt::NoModifier);

			QApplication::sendEvent(tree, &down);
			QCoreApplication::processEvents();
		}
		v.hide();
		CHECK(opened.isEmpty() && tree->currentItem() && tree->currentItem() != tree->topLevelItem(0)->child(0),
		      "Down in the list opened the conversation it reached, or did not move");
	}
	/* READ MARKS FOR ONE CONVERSATION, sec 1274: three ways, the one
	 * standing marked; chosen, set or cleared for bob's key alone. */
	CHECK(v.actions(0, 0).contains("Read marks: As everywhere (off) *")
	              && v.actions(0, 0).contains("Read marks: Tell them when I read"),
	      "bob's row did not offer read marks three ways, following marked");
	CHECK(v.act(0, 0, "Read marks: Don't tell them") && !strcmp(read_choice, "off")
	              && v.actions(0, 0).contains("Read marks: Don't tell them *")
	              && v.status() == "bob is not told when you read.",
	      "bob's own choice was not set, marked and said");
	CHECK(v.act(0, 0, "Read marks: As everywhere (off) *") && !read_choice[0]
	              && v.actions(0, 0).contains("Read marks: As everywhere (off) *"),
	      "bob's choice was not cleared to follow the choice everywhere");
	/* WHETHER BOB SEES THIS USER TYPING, sec 1813: the same three ways,
	 * following "on" everywhere by default. */
	CHECK(v.actions(0, 0).contains("Typing: As everywhere (on) *")
	              && v.actions(0, 0).contains("Typing: Don't show them"),
	      "bob's row did not offer typing three ways, following marked");
	CHECK(v.act(0, 0, "Typing: Don't show them") && !strcmp(typing_choice, "off")
	              && v.actions(0, 0).contains("Typing: Don't show them *")
	              && v.status() == "bob does not see when you type.",
	      "bob's typing choice was not set, marked and said");
	CHECK(v.act(0, 0, "Typing: As everywhere (on) *") && !typing_choice[0]
	              && v.status() == "bob follows your choice for every conversation.",
	      "bob's typing choice was not cleared to follow");
	/* A SETTING NOT READ IS SAID UNREAD, sec 2029: "As everywhere (off)"
	 * said of a read that failed, following marked, and a choice made
	 * from it written over a value nobody saw. */
	settings_unread = 1;
	{
		const QStringList offered = v.actions(0, 0);

		CHECK(!offered.contains("Read marks: As everywhere (off) *") && !offered.contains("Typing: As everywhere (off) *")
		              && offered.contains("Read marks: As everywhere (not read)")
		              && offered.contains("Typing: As everywhere (not read)"),
		      "a read-marks or typing setting that could not be read was offered as off, or following");
		settings_written = 0;
		CHECK(!v.act(0, 0, "Read marks: As everywhere (not read)") && !v.act(0, 0, "Typing: Don't show them")
		              && settings_written == 0 && v.status().contains("could not be read"),
		      "a choice made over a setting not read was written, or not said");
	}
	settings_unread = 0;
	CHECK(v.actions(0, 0).contains("Read marks: As everywhere (off) *"), "read again, the setting is said");
	/* WRITTEN OUT AS TEXT FROM A ROW'S MENU, sec 1991: a contact's and a
	 * group's, by the name the node takes. */
	{
		QTemporaryDir out;
		const QString to = out.filePath("bob.txt"), team = out.filePath("family.txt");

		CHECK(v.actions(0, 0).contains("Save the conversation as text...")
		              && v.actions(1, 0).contains("Save the conversation as text..."),
		      "a contact's or a group's row did not offer to write the conversation out");
		CHECK(v.export_to("bob", to) && !strcmp(exported, ("get message bob export " + to).toUtf8().constData())
		              && v.status().startsWith("Wrote 4 line(s) with bob, ") && QFile::exists(to),
		      "bob's conversation was not written out where asked, or not said");
		CHECK(v.export_to("@family", team)
		              && !strcmp(exported, ("get message @family export " + team).toUtf8().constData())
		              && v.status().startsWith("Wrote 4 line(s) with family (group), "),
		      "a group's conversation was not written out by its @NAME");
	}
	CHECK(v.open(1, 0) && opened == "@family", "a group's conversation was not opened as @NAME");
	CHECK(!v.open(1, 5), "a row that is not there was opened");
	/* A REFRESH KEEPS THE ROW CHOSEN, sec 1225: family's, under Groups. */
	{
		auto *tree = v.findChild<QTreeWidget *>();

		/* ON A DESKTOP THE OPEN ONE STAYS CHOSEN, sec 1496 (sec 1232's
		 * clearing is a phone's, which leaves the list). */
		CHECK(tree && tree->currentItem() && tree->currentItem()->text(0).startsWith("family")
		              && v.chosen() == "@family",
		      "a conversation opened on a desktop was not left chosen");
		tree->setCurrentItem(tree->topLevelItem(1)->child(0));
		opened.clear();
		CHECK(v.refresh() && tree && tree->currentItem() && tree->currentItem()->text(0).startsWith("family")
		              && tree->currentItem()->isSelected() && opened.isEmpty(),
		      "a refresh dropped the conversation chosen, or opened it");
		/* WHAT IS FOLDED STAYS SO (sec 2176): each poll opened it again.
		 * Not over what is looked for by name, which is shown. */
		if (tree) {
			tree->topLevelItem(0)->setExpanded(false);
			CHECK(v.refresh() && !tree->topLevelItem(0)->isExpanded() && tree->topLevelItem(1)->isExpanded(),
			      "a refresh opened the contacts somebody had folded, or folded the groups");
			/* A HEADING MORE, of those put away: each is known by its own name. */
			put_away << BOB_24;
			CHECK(v.refresh() && v.shown().last().startsWith("Put away") && !tree->topLevelItem(0)->isExpanded()
			              && tree->topLevelItem(1)->isExpanded() && !v.away_shown(),
			      "one put away on another device folded or opened another heading");
			put_away.clear();
			(void)v.refresh();
			v.find_named("bo");
			CHECK(tree->topLevelItem(0)->isExpanded() && tree->topLevelItem(0)->childCount() == 1,
			      "a name looked for was found under what was folded, and not shown");
			v.find_named("");
			CHECK(tree->topLevelItem(0)->isExpanded(), "fixture: the contacts open again");
		}
		opened.clear();
	}
	/* A ROW PRESSED WHILE THE LIST IS FILLED AGAIN (fuzzypickles' Android
	 * walk, item 3): the refill waits for the release, and the tap opens
	 * the row pressed. */
	{
		auto *tree = v.findChild<QTreeWidget *>();
		v.resize(1000, 600);
		v.show();
		app.processEvents();
		QTreeWidgetItem *bob = tree && tree->topLevelItemCount() ? tree->topLevelItem(0)->child(0) : nullptr;
		const QPoint at = bob ? tree->visualItemRect(bob).center() : QPoint();
		const bool is_bob = bob && bob->text(0).startsWith("bob");
		const QPointF global = tree ? QPointF(tree->viewport()->mapToGlobal(at)) : QPointF();
		bool refreshed = false;
		opened.clear();
		if (bob) {
			QMouseEvent press(QEvent::MouseButtonPress, QPointF(at), global, Qt::LeftButton, Qt::LeftButton,
			                  Qt::NoModifier);
			QApplication::sendEvent(tree->viewport(), &press);
			refreshed = v.refresh();
			QMouseEvent release(QEvent::MouseButtonRelease, QPointF(at), global, Qt::LeftButton, Qt::NoButton,
			                    Qt::NoModifier);
			QApplication::sendEvent(tree->viewport(), &release);
			/* LAID OUT once let go, by qtkit_refill, which looks every 50 ms
			 * (sec 2045). */
			QElapsedTimer waited;
			waited.start();
			do
				QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
			while (!v.shown().value(1).startsWith("  bob") && waited.elapsed() < 2000);
		}
		CHECK(is_bob && refreshed && opened == "bob"
		              && v.shown().value(1).startsWith("  bob"),
		      "a row pressed while the list was filled again was not opened, or the list not filled after");
		v.hide();
	}

	/* EACH ROW'S MENU. */
	QString what, to;
	v.on_action([&what, &to](const QString &w, const QString &t) {
		what = w;
		to = t;
	});
	CHECK(v.actions(0, 0).mid(0, 6)
	              == QStringList({ "Send a file...", "Call", "Video call", "Share my location: exactly",
	                               "Share my location: within a kilometre", "Share my location: within ten kilometres" }),
	      "a contact's menu did not offer its calls and sharing at each precision");
	/* IS IT REALLY THEM, sec 1873: offered where the host takes it, with their key. */
	{
		QString key, name;

		CHECK(!v.actions(0, 0).contains("Is it really them?") && !v.act(0, 0, "Is it really them?"), "a check is offered that nobody carries out");
		v.on_check([&key, &name](const QString &k, const QString &n) {
			key = k;
			name = n;
		});
		CHECK(v.actions(0, 0).contains("Is it really them?") && v.act(0, 0, "Is it really them?") && key.size() == 64 && !name.isEmpty()
		              && !v.actions(1, 0).contains("Is it really them?"),
		      "a contact is not handed over to be checked, or a group is");
	}
	CHECK(v.actions(0, 1).value(3) == "Stop sharing my location",
	      "a contact who sees this user's location was not offered to stop");
	/* LINES THAT GO AFTER A TIME, sec 2160: what stands marked, a time chosen twice, and never
	 * chosen once; with what is promised and what is not said between. */
	CHECK(v.actions(0, 0).contains("Lines go: Never *") && v.actions(0, 0).contains("Lines go: After a day")
	              && v.act(0, 0, "Lines go: After a day") && !bob_fade
	              && v.status() == "Choose \"After a day\" again: lines with bob written from now on go from your devices then, "
	                               "and bob is told. Theirs go only if they choose the same, and nothing can hold them to it.",
	      "how long lines stay was changed at once, or what it is worth was not said");
	CHECK(v.act(0, 0, "Lines go: After a week") && !bob_fade, "asked about a day, a week was set");
	CHECK(v.act(0, 0, "Lines go: After a week") && bob_fade == 604800u && v.actions(0, 0).contains("Lines go: After a week *")
	              && v.actions(0, 0).contains("Lines go: Never"),
	      "how long lines stay was not set, or not marked");
	CHECK(v.act(0, 0, "Lines go: Never") && !bob_fade
	              && v.status() == "Lines with bob written from now on stay on your devices.",
	      "lines were not kept again");
	/* CLEARED, sec 2159: chosen once it says what goes and that it stays gone; again, done;
	 * and one conversation asked about never clears another. */
	asked[0] = '\0';
	CHECK(v.actions(0, 0).contains("Clear chat") && v.actions(1, 0).contains("Clear chat") && v.act(0, 0, "Clear chat")
	              && !asked[0]
	              && v.status() == "Choose \"Clear chat\" again to delete everything with bob up to now, on all your devices. "
	                               "It cannot be undone. Other people keep their copies.",
	      "a chat was cleared at once, or what goes was not said");
	/* AND HOW MANY OF ITS LINES STAY, sec 2185: those this user keeps. */
	dan_keeps = true;
	CHECK(v.act(0, 1, "Clear chat") && !strstr(asked, "here all") && v.status().contains("cleared") == false
	              && v.status().endsWith("Other people keep their copies. 2 line(s) you keep stay."),
	      "what a clear leaves was not said");
	dan_keeps = false;
	CHECK(v.act(1, 0, "Clear chat") && !strstr(asked, "here all"), "asked about one chat, another was cleared");
	/* ASKED ABOUT BOB, and his name another's by the second choice: that chat is asked about
	 * itself, and his goes by his key whatever he is called. */
	{
		const auto row_of = [&v](const char *name) {
			const QTreeWidgetItem *people = v.findChild<QTreeWidget *>()->topLevelItem(0);

			for (int i = 0; people && i < people->childCount(); i++)
				if (people->child(i)->text(0).startsWith(QLatin1String(name)))
					return i;
			return -1;
		};
		by_key.clear();
		CHECK(v.act(0, row_of("bob"), "Clear chat") && by_key.isEmpty(), "fixture: bob's chat asked about");
		bobs_name_taken = 1;
		CHECK(v.refresh() && row_of("rob") >= 0 && row_of("bob") >= 0, qPrintable("fixture: the names: " + v.shown().join('|')));
		CHECK(v.act(0, row_of("bob"), "Clear chat") && by_key.isEmpty() && v.status().startsWith("Choose \"Clear chat\" again"),
		      qPrintable("the chat of whoever has the name now was cleared, asked about once: " + QString(by_key)));
		CHECK(v.act(0, row_of("rob"), "Clear chat") && by_key.isEmpty() && v.act(0, row_of("rob"), "Clear chat")
		              && by_key == "remove message " BOB " here all",
		      qPrintable("a chat was not cleared by whose it is: " + QString(by_key)));
		/* A MEMBER TO TAKE OUT, no less: asked of one, chosen again of another. */
		by_key.clear();
		bobs_name_taken = 0;
		CHECK(v.refresh() && v.act(1, 0, "Remove: bob") && by_key.isEmpty(), "fixture: bob asked about");
		bobs_name_taken = 1;
		CHECK(v.refresh() && v.act(1, 0, "Remove: bob") && by_key.isEmpty(),
		      qPrintable("a member was taken out who was not asked about: " + QString(by_key)));
		CHECK(v.act(1, 0, "Remove: bob") && by_key == "remove member " FAMILY " " DAN, qPrintable("a member was not taken out by key: " + by_key));
		/* ONE CHOSEN IN A MENU drawn when the name was theirs. */
		QTreeWidget *rows = v.findChild<QTreeWidget *>();
		bobs_name_taken = 0;
		(void)v.refresh();
		rows->setCurrentItem(rows->topLevelItem(1)->child(0));
		fzn_menu_set_exec([](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
			bobs_name_taken = 1;
			for (QAction *a : menu->findChildren<QAction *>())
				if (a->data().toString() == "Remove: bob")
					return a;
			return nullptr;
		});
		by_key.clear();
		v.show_chosen_menu(QPoint(0, 0));
		fzn_menu_set_exec(nullptr);
		CHECK(by_key.isEmpty() && v.status() == "bob is somebody else now. Nothing was changed.",
		      qPrintable("a menu's member was taken for whoever has the name now: " + v.status()));
		bobs_name_taken = 0;
		(void)v.refresh();
		/* AS IT STOOD BEFORE: the group's asked about once. */
		(void)v.act(1, 0, "Clear chat");
		asked[0] = '\0';
	}
	CHECK(v.act(1, 0, "Clear chat") && strstr(asked, "remove message @family here all")
	              && v.status().startsWith("The chat with family (group) is cleared."),
	      "a chat chosen again was not cleared, or not said");
	/* AN EMPTIED CHAT IS NOT LEFT MARKED UNREAD by hand (sec 2145); and what is
	 * typed there and not sent stays (sec 2162). */
	dan_marked = 1;
	CHECK(v.refresh() && v.actions(0, 1).contains("Remove the unread mark") && v.act(0, 1, "Clear chat") && dan_marked
	              && v.act(0, 1, "Clear chat") && strstr(asked, "remove message dan here all") && !dan_marked
	              && v.actions(0, 1).contains("Mark unread") && v.status().startsWith("The chat with dan is cleared."),
	      qPrintable("a chat cleared was still marked unread: " + v.shown().join('|') + v.status()));
	drafts_keyed = 1;
	drafts_let_go = 0;
	CHECK(v.act(0, 0, "Clear chat") && v.act(0, 0, "Clear chat") && strstr(asked, "remove message bob here all") && !drafts_let_go
	              && v.shown().value(1).contains("Draft: his"),
	      qPrintable("what was typed and not sent went with the chat, or off its row: " + v.shown().join('|')));
	drafts_keyed = 0;
	(void)v.refresh();
	asked[0] = '\0';
	CHECK(v.act(0, 0, "Video call") && what == "video" && to == "bob", "a video call was not handed over");
	/* THE HOST TOLD A SHARE (sec 1513), to say what is true of the device. */
	QStringList located;
	v.on_location_shared([&located](const QString &who, bool on) { located << who + (on ? " on" : " off"); });
	CHECK(v.act(0, 0, "Share my location") && !strcmp(asked, "grant stream location bob 0\n")
	              && v.status() == "bob can see your position now.",
	      "sharing location with a contact was not done and said");
	/* AT A PRECISION CHOSEN, sec 1501: within a kilometre is coarse, 1. */
	asked[0] = '\0';
	CHECK(v.act(0, 0, "Share my location: within a kilometre") && !strcmp(asked, "grant stream location bob 1\n"),
	      "sharing location within a kilometre was not asked at that precision");
	CHECK(v.act(0, 1, "Stop sharing my location") && strstr(asked, "revoke stream location dan\n")
	              && v.status() == "dan no longer sees your position.",
	      "no longer sharing was not done and said");
	CHECK(v.actions(1, 0).mid(0, 3) == QStringList({ "Send a file...", "Call everyone", "Members and admins..." }),
	      "a group's menu was not offered");
	CHECK(v.act(1, 0, "Send a file...") && what == "file" && to == "@family",
	      "a file to a group was not handed over as @NAME");
	CHECK(v.act(1, 0, "Members and admins...") && what == "members" && to == "family",
	      "a group's members were not handed over by its name");
	CHECK(v.act(1, 0, "Call everyone") && what == "call" && to == "@family",
	      "calling a group was not handed over as the group's call, @NAME");
	CHECK(!v.act(1, 0, "Video call") && !v.act(0, 9, "Call"), "a choice not offered was carried out");
	/* THE ROW'S MENU ACTS ON THE ROW IT WAS OPENED ON, sec 2024: a line from
	 * dan while bob's menu is open moves dan up to where bob stood, and
	 * "Share my location" chosen for bob is for bob still -- not for whoever
	 * stands there now. And one gone while the menu was open is refused,
	 * saying so. */
	{
		QTreeWidget *rows = v.findChild<QTreeWidget *>();
		QTreeWidgetItem *bob_row = rows && v.refresh() ? rows->topLevelItem(0)->child(0) : nullptr;

		CHECK(bob_row && bob_row->text(0).startsWith("bob"), "fixture: bob first");
		if (rows && bob_row) {
			rows->setCurrentItem(bob_row);
			fzn_menu_set_exec([&v](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
				QAction *pick = nullptr;
				for (QAction *a : menu->findChildren<QAction *>())
					if (a->data().toString() == "Share my location: exactly")
						pick = a;
				/* THE HOST'S POLL while the menu is open. */
				dan_wrote = 1;
				(void)v.refresh();
				return pick;
			});
			asked[0] = '\0';
			v.show_chosen_menu(QPoint(0, 0));
			fzn_menu_set_exec(nullptr);
			CHECK(rows->topLevelItem(0)->child(0) && rows->topLevelItem(0)->child(0)->text(0).startsWith("dan"),
			      "fixture: dan's line did not move him up");
			CHECK(!strcmp(asked, "grant stream location bob 0\n") && v.status() == "bob can see your position now.",
			      "a share chosen in bob's menu went to whoever stood in his row when the list moved");
			/* GONE while the menu was open: the group left on another device. */
			rows->setCurrentItem(rows->topLevelItem(1)->child(0));
			fzn_menu_set_exec([&v](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
				QAction *pick = nullptr;
				for (QAction *a : menu->findChildren<QAction *>())
					if (a->data().toString() == "Send a file...")
						pick = a;
				family_gone = 1;
				(void)v.refresh();
				return pick;
			});
			what.clear();
			v.show_chosen_menu(QPoint(0, 0));
			fzn_menu_set_exec(nullptr);
			family_gone = 0;
			CHECK(what.isEmpty() && v.status() == "family is no longer listed.",
			      "a choice made in the menu of a conversation gone meanwhile was carried out, or not refused aloud");
			dan_wrote = 0;
			(void)v.refresh();
		}
	}
	/* THE GRANTS UNREAD, sec 2024: not offered as shared nor as not, and said. */
	grants_unread = 1;
	CHECK(!v.actions(0, 0).join(" ").contains("location") && v.status() == "the grants are not to be read now",
	      "grants unread were offered as none, or not said");
	grants_unread = 0;

	/* THE LIST GONE WHILE A ROW'S MENU STOOD: nothing done, and the program
	 * goes on (sec 2182). */
	{
		auto *gone = new fzn_conversations_view(node, nullptr);
		QTreeWidget *rows = gone->findChild<QTreeWidget *>();

		CHECK(rows && gone->refresh() && rows->topLevelItem(0) && rows->topLevelItem(0)->child(0), "fixture: a list");
		rows->setCurrentItem(rows->topLevelItem(0)->child(0));
		fzn_menu_set_exec([&gone](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
			QAction *any = menu->actions().value(0);

			delete gone;
			gone = nullptr;
			return any;
		});
		gone->show_chosen_menu(QPoint(0, 0));
		fzn_menu_set_exec(nullptr);
		CHECK(!gone, "the row's menu was not opened");
	}

	/* A ROW'S MENU ON A PHONE, sec 2159: with everything in it, bob's and the
	 * family's each fit 320 by 460, every entry `actions` gives once in it, what is
	 * chosen seldom under More, and who is in the group under its own. */
	{
		static QStringList top, all, under_mute;
		static QSize widest;
		static int tallest;
		QTreeWidget *rows = v.findChild<QTreeWidget *>();

		/* THE LONGEST: not muted, so five ways to. */
		family_named = family_timed = 1;
		(void)v.refresh();
		for (int g = 0; rows && g < 2; g++) {
			top.clear();
			all.clear();
			under_mute.clear();
			widest = QSize();
			tallest = 0;
			rows->setCurrentItem(rows->topLevelItem(g)->child(0));
			fzn_menu_set_exec([](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
				for (QAction *a : menu->actions())
					top << a->text();
				for (QAction *a : menu->findChildren<QAction *>())
					if (!a->menu() && a->data().isValid())
						all << a->data().toString();
				QList<QMenu *> each = menu->findChildren<QMenu *>();
				for (QMenu *m : each << menu) {
					for (QAction *a : m->title() == "Mute" ? m->actions() : QList<QAction *>())
						under_mute << a->text();
					widest = widest.expandedTo(m->sizeHint());
					if (qEnvironmentVariableIsSet("FZN_SHOT_DIR") && (m == menu || m->title() == "More" || m->title() == "Mute")) {
						m->resize(m->sizeHint());
						fzn_test_shot(m, m->title() == "Mute" ? "conversations_menu_mute" : m == menu ? (top.contains("Call everyone") ? "conversations_menu_group" : "conversations_menu")
						                           : (top.contains("Call everyone") ? "conversations_menu_group_more" : "conversations_menu_more"));
					}
				}
				tallest = menu->actions().size();
				return nullptr;
			});
			v.show_chosen_menu(QPoint(0, 0));
			fzn_menu_set_exec(nullptr);
			QStringList want = v.actions(g, 0);
			want.sort();
			all.sort();
			CHECK(all == want, qPrintable("a row's menu left something out, or had it twice: " + all.join('|')));
			CHECK(tallest <= 10 && widest.width() <= 320 && widest.height() <= 460,
			      qPrintable(QStringLiteral("a row's menu is %1 by %2 with %3 rows: ").arg(widest.width()).arg(widest.height()).arg(tallest) + top.join('|')));
			CHECK(top.contains("More") && top.last() == "More" && !top.contains("Clear chat") && !top.contains("Read marks")
			              && top.contains("Send a file...") && top.contains("Mute") && top.contains("Change the members") == (g == 1) && !under_mute.isEmpty()
			              && under_mute.contains("On this device only") && under_mute.size() == 6,
			      qPrintable("what is chosen often was not at hand, or the rest was: " + top.join('|')));
		}
		family_named = family_timed = 0;
		(void)v.refresh();
	}

	/* A GROUP'S MEMBERS FROM ITS ROW'S MENU, sec 1246: an admin offered each
	 * member made an admin or removed, and this device's copy deleted; the
	 * change waiting on other admins said so; the deletion asked once and
	 * done the second time; and one who is not an admin refused, saying
	 * why. */
	/* THE HOST TOLD, sec 1508: every result or refusal, and a group whose
	 * members changed. */
	QStringList noticed, changed;
	v.on_notice([&noticed](const QString &line) { noticed << line; });
	v.on_members_changed([&changed](const QString &group) { changed << group; });
	{
		const QStringList offered = v.actions(1, 0);
		/* A CONTACT ADDED FROM A PREKEY, sec 1502: no root key, so offered
		 * disabled saying why, and refused if chosen. */
		CHECK(offered.contains("Add a member: eve")
		              && v.refused("Add a member: eve") == "added from a prekey; no verified identity"
		              && v.refused("Add a member: bob").isEmpty() && !v.act(1, 0, "Add a member: eve")
		              && !strstr(asked, "add member family eve"),
		      "a contact added from a prekey was offered to a group as if verified");
		v.actions(1, 0);

		CHECK(offered.contains("Make an admin: bob") && offered.contains("Remove: dan")
		              && offered.contains("Leave the group") && !offered.contains("Remove: you"),
		      "an admin was not offered each member to make an admin or remove");
		asked[0] = '\0';
		/* ASKED INLINE FIRST, sec 1501: chosen once, said; again, done. */
		CHECK(v.act(1, 0, "Make an admin: bob") && !strstr(asked, "add admin family bob")
		              && v.status() == "Choose \"Make an admin: bob\" again to make bob an admin of family.",
		      "making an admin was done at once, not asked");
		CHECK(v.act(1, 0, "Make an admin: bob") && strstr(asked, "add admin family bob")
		              && v.status() == "Asked. It takes effect when 1 more admin asks.",
		      "making an admin, waiting on another admin, was not said so");
		CHECK(v.act(1, 0, "Remove: dan") && !strstr(asked, "remove member family dan")
		              && v.status() == "Choose \"Remove: dan\" again to take dan out of family.",
		      "removing a member was done at once, not asked");
		CHECK(v.act(1, 0, "Remove: dan") && strstr(asked, "remove member family dan")
		              && v.status() == "dan is no longer in family.",
		      "a member removed was not removed, said");
		CHECK(changed == QStringList({ "family", "family" }) && noticed.contains("dan is no longer in family.")
		              && noticed.contains("Choose \"Remove: dan\" again to take dan out of family."),
		      "the host was not told the members changed, or the lines said");
		CHECK(v.act(1, 0, "Leave the group") && !strstr(asked, "remove group family")
		              && v.status().startsWith("Choose \"Leave the group\" again to leave family on all your devices"),
		      "a group was left at once, not asked, or not said to be left everywhere");
		CHECK(v.act(1, 0, "Leave the group") && strstr(asked, "remove group family")
		              && v.status() == "You have left family.",
		      "a group left by choosing it again was not");
		v.refresh();
		members_mode = 3;
		const QStringList barred = v.actions(1, 0);
		CHECK(barred.contains("Add a member") && v.refused("Add a member") == "only the group's admins change who is in it"
		              && !v.act(1, 0, "Add a member") && v.status() == "only the group's admins change who is in it",
		      "one who is not an admin was offered the members' changes, or not told why");
		members_mode = 0;
		/* A NEW GROUP, sec 1483: made by its name and said; a blank name not
		 * asked. */
		asked[0] = '\0';
		CHECK(!v.create_group("   ") && !asked[0] && v.status() == "Name the group.",
		      "a group of no name was asked for");
		/* NO NAME IS BOTH (sec 1513): a group named as a contact refused. */
		CHECK(!v.create_group("bob") && !strstr(asked, "add group bob")
		              && v.status() == "A contact is already called bob; name the group otherwise.",
		      "a group was made with a contact's name");
		CHECK(located == QStringList({ "bob on", "bob on", "dan off", "bob on" }),
		      "the host was not told each share as the node took it");
		/* ON THIS DEVICE ALONE, sec 2028: the others still serve it, said so and the
		 * host told how far it reached. */
		{
			QStringList reached;

			v.on_location_shared([&reached](const QString &who, bool on, bool everywhere) {
				reached << who + (on ? " on" : " off") + (everywhere ? " everywhere" : " here");
			});
			CHECK(v.act(0, 1, "Stop sharing my location") && reached == QStringList({ "dan off everywhere" }),
			      "a share that reached every device was not told the host so");
			share_host_only = 1;
			CHECK(v.act(0, 1, "Stop sharing my location")
			              && v.status().startsWith("Stopped on this device only: dan still sees your position")
			              && reached.value(1) == "dan off here",
			      "a share stopped on this device alone was said to be stopped everywhere, or the host not told");
			share_host_only = 0;
		}
		CHECK(v.create_group("gardeners") && strstr(asked, "add group gardeners")
		              && v.status() == "Made the group gardeners; add its members from its menu.",
		      "a new group was not made by its name, or not said");
	}

	/* CALL EVERYONE OFFERED DISABLED, SAYING WHY, sec 1232. */
	(void)v.actions(1, 0);
	CHECK(v.refused("Call everyone").isEmpty(), "calling a group of two was refused");
	members_mode = 1;
	(void)v.actions(1, 0);
	CHECK(v.refused("Call everyone") == "nobody else to call yet",
	      "a group of this user alone offered a call without saying there is nobody");
	/* A LARGE GROUP RUNG AS ITS OWN CALL, sec 1984: the node rings its members,
	 * so no count of names a client could hand over refuses it. */
	members_mode = 2;
	(void)v.actions(1, 0);
	CHECK(v.refused("Call everyone").isEmpty() && v.act(1, 0, "Call everyone") && to == "@family",
	      "a group of many was refused a call, or not handed over as the group's");
	members_mode = 0;

	/* THE ROW AS A MESSENGER LAYS IT OUT, sec 1232: the unread count its own
	 * bold mark; the host's badge beside a contact, dimmed when stale. */
	v.set_badge([](const QString &name, bool *stale) {
		if (name == "dan")
			*stale = true;
		return name == "bob" ? QStringLiteral("near") : name == "dan" ? QStringLiteral("2 h ago") : QString();
	});
	{
		auto *tree = v.findChild<QTreeWidget *>();
		QTreeWidgetItem *bob = tree && v.refresh() ? tree->topLevelItem(0)->child(0) : nullptr;
		QTreeWidgetItem *dan = bob ? tree->topLevelItem(0)->child(1) : nullptr;

		CHECK(bob && bob->text(3) == "2" && bob->font(3).bold() && bob->text(0).startsWith("bob -- ")
		              && !bob->text(0).contains("unread"),
		      "bob's two unread were not a mark of their own");
		CHECK(bob && dan && bob->text(1) == "near" && dan->text(1) == "2 h ago"
		              && dan->foreground(1) != bob->foreground(1)
		              && fzn_contrast(dan->foreground(1).color(), v.palette().color(QPalette::Base)) >= FZN_CONTRAST_LEAST
		              && v.shown().at(1) == "  bob -- see you at 8 [near] -- 23:50 (2 unread)",
		      "the host's badge was not beside each contact, the stale one dimmed");
	}

	silent = 1;
	CHECK(!v.refresh() && v.status() == "The node did not answer.", "a silent node was not said so");

	/* ONE LIST ON A PHONE, sec 1245: no headings, newest first, contacts
	 * and groups together, the group marked; a group and a contact still
	 * opened by their place among their kind; a desktop's two headings
	 * back at its width. */
	silent = 0;
	v.show();
	v.resize(320, 600);
	app.processEvents();
	{
		const QStringList rows = v.shown();

		CHECK(v.flat() && rows.size() == 3 && rows.value(0).startsWith("  bob -- ")
		              && rows.value(1).startsWith("  family -- ") && rows.value(1).contains("(group)")
		              && rows.value(2).startsWith("  dan -- ") && !rows.contains("Contacts"),
		      "on a phone the conversations were not one list, newest first, the group marked");
		auto *tree = v.findChild<QTreeWidget *>();
		CHECK(tree && tree->topLevelItemCount() == 3 && !tree->topLevelItem(1)->icon(0).isNull()
		              && tree->topLevelItem(1)->data(0, Qt::AccessibleDescriptionRole).toString() == "a group"
		              && tree->topLevelItem(0)->data(0, Qt::AccessibleDescriptionRole).toString().isEmpty(),
		      "flat, the group was not marked as one, or a contact was");
		/* A CONTACT'S PICTURE, its initial (sec 1264). */
		CHECK(!tree->topLevelItem(0)->icon(0).isNull() && !tree->topLevelItem(2)->icon(0).isNull(),
		      "flat, a contact had no picture");
		opened.clear();
		CHECK(v.open(1, 0) && opened == "@family" && v.open(0, 0) && opened == "bob",
		      "flat, a group or a contact was not opened by its place among its kind");
	}
	v.resize(800, 600);
	app.processEvents();
	CHECK(!v.flat() && v.shown().value(0) == "Contacts", "a desktop's width did not bring the headings back");
	/* AND WHAT THE REFRESH SAID STAYS through a change of width. */
	silent = 1;
	CHECK(!v.refresh(), "fixture: a silent node");
	v.resize(320, 600);
	app.processEvents();
	CHECK(v.flat() && v.status() == "The node did not answer.", "a change of width wiped what the refresh said");
	silent = 0;
	v.hide();

	/* THE INITIAL'S COLOUR, sec 1264: one name one colour, in any case;
	 * two names apart; white on it 4.5:1 or better for every name tried. */
	{
		int legible = 0;

		for (int i = 0; i < 300; i++) {
			const QColor c = fzn_conversations_view::initial_colour(QStringLiteral("name%1").arg(i));
			auto lin = [](double v) { return v <= 0.03928 ? v / 12.92 : pow((v + 0.055) / 1.055, 2.4); };
			const double l = 0.2126 * lin(c.redF()) + 0.7152 * lin(c.greenF()) + 0.0722 * lin(c.blueF());

			legible += 1.05 / (l + 0.05) >= 4.5;
		}
		CHECK(fzn_conversations_view::initial_colour("bob") == fzn_conversations_view::initial_colour("Bob")
		              && fzn_conversations_view::initial_colour("bob") != fzn_conversations_view::initial_colour("dan")
		              && legible == 300,
		      "an initial's colour was not the name's alone, or white on it was not 4.5:1");
	}

	/* WHAT A HOST HOSTING THE LIST WANTS OF IT, sec 1496 (fuzzypickles,
	 * inbox 20261126T2240Z). */
	{
		fzn_conversations_view w(node, nullptr);
		w.set_now(1700006000u);
		QStringList told;
		QString opened_here;
		int opens = 0;
		auto *tree = w.findChild<QTreeWidget *>();

		silent = 0;
		twin = 1;
		w.resize(800, 600);
		w.on_open([&opened_here, &opens](const QString &to) {
			opened_here = to;
			opens++;
		});
		w.on_chosen([&told](const QString &to, bool person) { told << to + (person ? " by a person" : " by a refresh"); });
		CHECK(w.refresh(), "fixture: the twins listed");
		/* NEWEST FIRST BY THE VIEW, whatever order the node gave. */
		CHECK(w.shown().value(1).startsWith("  bob") && w.shown().value(2).startsWith("  family"),
		      "the contacts were not shown newest first by the view's own order");
		/* A CONTACT AND A GROUP SHARING A NAME, kept apart. */
		CHECK(w.select("family", false) && tree->currentItem()->text(0).startsWith("family -- old")
		              && w.select("family", true) && tree->currentItem()->text(0).startsWith("family -- carol"),
		      "a contact and a group called family were not told apart");
		/* LINES NOT DELIVERED, sec 1501: marked on bob's row with how long
		 * the oldest has waited -- the delivered one older still not it. */
		CHECK(w.shown().value(1).endsWith("{not delivered, 20 min}") && !w.shown().value(2).contains("{"),
		      "a contact's lines not delivered were not marked with the oldest one's wait");
		/* AND IN A 230 px PANE UNDER HEADINGS (sec 1517, fuzzypickles'
		 * 20261127T1121Z): the name column holds the widest name; the
		 * waiting text and when are what is cut. */
		{
			fzn_conversations_view pane(node, nullptr);
			auto *pane_tree = pane.findChild<QTreeWidget *>();
			const QFontMetrics fm(pane_tree->font());
			pane.set_layout(0);
			pane.resize(230, 400);
			pane.show();
			(void)pane.refresh();
			QApplication::processEvents();
			CHECK(!pane_tree->isColumnHidden(4)
			              && pane_tree->header()->sectionSize(0)
			                         >= 2 * pane_tree->indentation() + fm.horizontalAdvance("family") + 4
			              && pane_tree->header()->length() <= pane_tree->viewport()->width(),
			      "in a narrow pane the waiting text or when took the width the names needed");
		}
		/* A CONTACT NO LONGER ACTIVE, sec 1499: listed, but sending and
		 * calling offered disabled saying why, and refused if chosen. */
		CHECK(w.select("family", false) && w.chosen_actions().contains("Call")
		              && w.refused("Call") == "removed on another of your devices"
		              && !w.chosen_actions().contains("Share my location") && !w.act_chosen("Call")
		              && w.status() == "family is removed on another of your devices.",
		      "a suspended contact was offered sending and calling as if ordinary");
		/* COUNTS, and changed at once by the host marking one read. */
		CHECK(w.contacts_count() == 2 && w.groups_count() == 1 && w.unread_total() == 6,
		      "the counts for a host were not contacts, groups and every unread line");
		w.mark_read("@family");
		CHECK(w.unread_total() == 3, "marking a conversation read did not change the count at once");
		/* ONE CLICK OPENS, and on a desktop it stays chosen, told as a
		 * person's choice; a refresh that loses it told as the refresh's. */
		QTreeWidgetItem *bob_row = tree->topLevelItem(0)->child(0);
		tree->itemClicked(bob_row, 0);
		tree->itemActivated(bob_row, 0);
		CHECK(opened_here == "bob" && opens == 1 && w.chosen() == "bob" && told == QStringList({ "bob by a person" }),
		      "one click did not open bob once, keep it chosen and tell the host");
		CHECK(w.refresh() && tree->currentItem() && tree->currentItem()->text(0).startsWith("bob"),
		      "a refresh did not keep the open conversation chosen");
		/* A RESTORE IS NO CHOICE, sec 1512: refreshes, their queued events
		 * run, open nothing again. */
		for (int k = 0; k < 3; k++) {
			w.refresh();
			QApplication::processEvents();
		}
		CHECK(opens == 1, "a refresh restoring the open conversation opened it again");
		twin = 0;
		w.refresh();
		CHECK(told.size() == 1 && w.chosen() == "bob", "fixture: bob still listed");
		/* THE CHOSEN ONE'S MENU, for a phone's More. */
		CHECK(w.chosen_actions().contains("Send a file..."), "the chosen conversation's menu was not offered");
		/* THE MENU THROUGH THE HOST'S HOOK, sec 1511: no popup of Qt's,
		 * which aborts an Android app under TalkBack; the hook's choice
		 * acted on as a click in the menu would be. */
		{
			QStringList seen;
			fzn_menu_set_exec([&seen](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
				QAction *pick = nullptr;
				for (QAction *a : menu->actions()) {
					seen << a->text();
					if (a->data().toString() == "Video call")
						pick = a;
				}
				return pick;
			});
			QString what, to;
			w.on_action([&what, &to](const QString &x, const QString &y) {
				what = x;
				to = y;
			});
			/* A POPUP OF QT'S, were one opened, closed rather than waited
			 * on: the test fails on it, it does not hang. */
			QTimer::singleShot(200, []() {
				if (QApplication::activePopupWidget())
					QApplication::activePopupWidget()->close();
			});
			w.show_chosen_menu(QPoint(0, 0));
			fzn_menu_set_exec(nullptr);
			CHECK(seen.contains("Send a file...") && what == "video" && to == "bob",
			      "the row's menu was not opened through the host's hook, or its choice not acted on");
		}
		/* A NEW GROUP NAMED INLINE, no dialog. */
		const fzn_test_keyboard keyboard;
		w.ask_group_name();
		QLineEdit *name = nullptr;
		for (QLineEdit *e : w.findChildren<QLineEdit *>())
			if (e->accessibleName() == "The new group's name")
				name = e;
		QPushButton *make = nullptr;
		for (QPushButton *b : w.findChildren<QPushButton *>())
			if (b->text() == "Make the group")
				make = b;
		CHECK(name && make && name->isVisibleTo(&w), "New group did not ask the name inline");
		CHECK(name && keyboard.field() == name, "New group asked a name with no keyboard on a phone");
		if (name && make) {
			name->setText("gardeners");
			make->click();
		}
		CHECK(name && !name->isVisibleTo(&w) && w.status().startsWith("Made the group gardeners"),
		      "the group named inline was not made");
		/* NEW GROUP HANDED TO THE HOST, sec 1508, when it has a form. */
		{
			int asked_new = 0;
			w.on_new_group([&asked_new]() { asked_new++; });
			make = nullptr;
			for (QPushButton *b : w.findChildren<QPushButton *>())
				if (b->text() == "New group")
					make = b;
			if (make)
				make->click();
			CHECK(asked_new == 1, "New group was not handed to the host that has a form");
			make = nullptr;
			for (QPushButton *b : w.findChildren<QPushButton *>())
				if (b->text() == "Make the group")
					make = b;
		}
		/* THE HOST'S OWN CONTROLS: ours hidden. */
		w.set_controls_shown(false);
		CHECK(!make->isVisibleTo(&w) && !w.findChild<QLabel *>()->isVisibleTo(&w),
		      "the host could not hide the view's own controls");
		/* A PHONE KEEPING HEADINGS, by the host's word (sec 1512): opened,
		 * the list is left, nothing chosen. */
		w.set_layout(0);
		/* A NARROW DESKTOP PANE UNDER HEADINGS (sec 1517, fuzzypickles'
		 * 20261127T1009Z): no sideways scroll, an empty column hidden, the
		 * name drawn first by a delegate of its own, and only after it cut. */
		{
			const QFontMetrics fm(tree->font());
			/* A NAME THAT RUNS TO THE LEFT, apart from what is said beside it, sec 2370. */
			CHECK(fzn_conversations_view::row_shown(fm, QString::fromUtf8("נועה"), " -- hi", 1000)
			              == QChar(0x2068) + QString::fromUtf8("נועה") + QChar(0x2069) + " -- hi",
			      "a name in Hebrew is not apart from the line beside it");
			const QString shown = fzn_conversations_view::row_shown(fm, "Ana", " -- a long line about the weekend",
			                                                        fm.horizontalAdvance("Ana -- a l"));
			CHECK(tree->horizontalScrollBarPolicy() == Qt::ScrollBarAlwaysOff && tree->itemDelegateForColumn(0)
			              && tree->isColumnHidden(1) && !tree->isColumnHidden(2),
			      "a narrow pane could scroll sideways, an empty column took width, or no delegate drew the name");
			CHECK(shown.startsWith("Ana -- ") && shown.length() < 34
			              && fzn_conversations_view::row_shown(fm, "Ana", " -- hi", 1000) == "Ana -- hi"
			              && fzn_conversations_view::row_shown(fm, "Anastasia", " -- hi there",
			                                                   fm.horizontalAdvance("Anastasia") + 1)
			                         .startsWith("Anastasia")
			              && fzn_conversations_view::row_shown(fm, "Anastasia", " -- hi",
			                                                   fm.horizontalAdvance("Ana"))
			                         .startsWith("A"),
			      "the name was not shown whole before the line was cut");
			CHECK(tree->topLevelItem(0)->child(0)->data(0, Qt::UserRole + 4).toInt() > 0,
			      "a row did not say how much of it is the name");
		}
		w.set_keep_chosen(0);
		tree->itemClicked(tree->topLevelItem(0)->child(0), 0);
		CHECK(!w.flat() && !tree->currentItem() && tree->selectedItems().isEmpty(),
		      "a host's phone with headings kept the conversation chosen after it was opened");
		/* NOR A HEADING tapped, sec 2202, which opens nothing. */
		const int before = opens;
		tree->setCurrentItem(tree->topLevelItem(0));
		tree->itemClicked(tree->topLevelItem(0), 0);
		CHECK(opens == before && !tree->currentItem() && tree->selectedItems().isEmpty(),
		      "a heading tapped on a phone stayed selected");
		w.set_keep_chosen(1);
		tree->setCurrentItem(tree->topLevelItem(0));
		tree->itemClicked(tree->topLevelItem(0), 0);
		CHECK(tree->currentItem() == tree->topLevelItem(0), "a desktop's heading lost the keys' place at a click");
		tree->setCurrentItem(nullptr);
		w.set_keep_chosen(-1);
		/* ON A PHONE, opened, the list is left with nothing highlighted. */
		w.set_layout(1);
		tree->itemClicked(tree->topLevelItem(0), 0);
		CHECK(w.flat() && opens == 3 && !tree->currentItem() && tree->selectedItems().isEmpty(),
		      "a conversation opened on a phone was left highlighted");
		/* COLOURS BY KEY: two contacts with one name differ. */
		CHECK(fzn_conversations_view::key_colour(QByteArray(32, '\x10'))
		              != fzn_conversations_view::key_colour(QByteArray(32, '\x90')),
		      "two keys gave one colour");
	}
	/* TURNED FROM A DESKTOP'S LAYOUT TO A PHONE'S with a row chosen, gone back from, and read
	 * again: nothing opens by itself, whichever way it is turned. */
	for (int way = 0; way < 3; way++) {
		fzn_conversations_view w(node, nullptr);
		int came = 0;

		w.resize(1000, 600);
		w.set_layout(0);
		if (!way)
			w.set_keep_chosen(1);
		w.on_open([&came](const QString &) { came++; });
		w.show();
		CHECK(w.refresh() && w.select("family", true), "fixture: the family chosen on a desktop");
		QCoreApplication::processEvents();
		w.set_layout(way == 2 ? -1 : way);
		if (!way)
			w.set_keep_chosen(0);
		if (way == 2)
			w.resize(320, 600);
		QCoreApplication::processEvents();
		came = 0;
		CHECK(w.refresh(), "fixture: read again");
		QCoreApplication::processEvents();
		CHECK(!came && w.findChild<QTreeWidget *>() && w.findChild<QTreeWidget *>()->selectedItems().isEmpty(),
		      "a list turned to a phone's opened the conversation chosen before by itself");
	}
	/* THE OPEN GROUP RENAMED, sec 2142: its row stays the chosen one, under the
	 * new name, and the host is told once what to call it. */
	{
		fzn_conversations_view w(node, nullptr);
		QStringList told;

		w.set_keep_chosen(1);
		w.on_open([](const QString &) {});
		w.on_chosen([&told](const QString &to, bool person) { told << to + (person ? " by a person" : " by a refresh"); });
		CHECK(w.refresh() && w.select("family", true) && w.chosen() == "@family", "fixture: the family chosen");
		family_renamed = 1;
		CHECK(w.refresh() && w.chosen() == "@Sunday walk" && w.refresh()
		              && told == QStringList({ "@Sunday walk by a refresh" }),
		      "a group renamed was not kept chosen under its new name, or the host was not told of it once");
		family_renamed = 0;
	}
	/* TWENTY THOUSAND, sec 1496 (fuzzypickles' list holds them, with their
	 * badges, in under a second): every one listed, none hidden past a
	 * cap, the newest first, and a refresh in a bounded time. */
	{
		fzn_conversations_view many(node, nullptr);
		QElapsedTimer took;
		int badges = 0;

		silent = 0;
		big = 1;
		many.set_badge([&badges](const QString &, bool *) {
			badges++;
			return QString();
		});
		struct timespec cpu0, cpu1;

		(void)clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu0);
		took.start();
		const bool done = many.refresh();
		const qint64 wall_ms = took.elapsed();
		(void)clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu1);
		const qint64 ms = (qint64)(cpu1.tv_sec - cpu0.tv_sec) * 1000 + (cpu1.tv_nsec - cpu0.tv_nsec) / 1000000;
		const QStringList rows = many.shown();
		fprintf(stderr, "conversations_view_test: 20000 contacts refreshed in %lld ms of CPU, %lld ms by the clock\n", (long long)ms,
		        (long long)wall_ms);
		CHECK(done && rows.size() >= (int)BIG_N && rows.join("\n").contains("c19999") && many.status().isEmpty()
		              && badges >= (int)BIG_N,
		      "twenty thousand conversations were not all listed, with their badges");
		CHECK(ms < REFRESH_BOUND_MS, "twenty thousand conversations took too long to refresh");
		big = 0;
	}
	/* EVERY LINE THAT WAITS, said under the list and opened in its place, sec 2186: one to a
	 * contact removed since can only be deleted, and one that waits leads to its chat. */
	{
		fzn_conversations_view w(node, nullptr);
		QString went;

		w.on_open([&went](const QString &to) { went = to; });
		CHECK(w.refresh() && w.later()->strip_words().isEmpty(), "lines that wait were said where there are none");
		later_waits = 1;
		CHECK(w.refresh() && w.later()->strip_words().startsWith("1 line(s) wait to be sent, the next on ")
		              && w.later()->strip_words().endsWith(" 1 line(s) not sent."),
		      "what waits and what was not sent is not said under the list");
		fzn_test_shot(&w, "conversations_view_later_strip");
		w.later()->open();
		const QStringList rows = w.later()->rows();
		CHECK(rows.size() == 2 && rows[0].startsWith("To a chat that is gone\nNot sent ")
		              && rows[0].endsWith(": they were no contact of yours any more.\nare you there") && rows[1].startsWith("To bob\nGoes on ")
		              && rows[1].endsWith("\nhappy birthday"),
		      "a line that waits does not say to whom");
		w.later()->select(0);
		QPushButton *now = nullptr, *place = nullptr;
		for (QPushButton *b : w.findChildren<QPushButton *>()) {
			now = b->text() == "Send now" && b->accessibleName() != "Send now what waits for the clock" ? b : now;
			place = b->text() == "Show the chat" ? b : place;
		}
		CHECK(now && place && !now->isEnabled() && !place->isEnabled(), "a line to nobody here was offered to be sent");
		CHECK(!w.later()->drop() && w.later()->drop() && !strcmp(last_later, "remove message " GONE_KEY " later 11111111111111111111111111111111"),
		      "a line to a contact removed could not be deleted");
		fzn_test_shot(&w, "conversations_view_later_list");
		w.later()->select(1);
		if (place)
			place->click();
		CHECK(went == "bob" && !w.later()->opened(), "a line that waits did not lead to its chat");
		later_waits = 0;
	}
	/* A GROUP'S LINE BY ONE WHO IS NO CONTACT, sec 2282: by digits until what they call
	 * themselves has come, and then by that. */
	{
		fzn_conversations_view w(node, nullptr);
		picture_node pictures;
		const auto says = [&](const QString &what) {
			for (const QString &t : w.shown())
				if (t.contains(what))
					return true;
			return false;
		};

		stranger = "01a9c84f316f931f";
		pictures.call(QByteArray::fromHex("01a9c84f316f931f0000000000000000000000000000000000000000000000aa"), "Bodil");
		w.answer_binary(picture_node::answer, &pictures);
		w.resize(800, 600);
		w.show();
		CHECK(w.refresh() && says("01a9c84f316f931f: line three"), "fixture: the family's line by digits");
		CHECK(picture_until([&]() { return says("~Bodil: line three"); }),
		      qPrintable("what a stranger calls themselves never came to the list: " + w.shown().join(" | ")));
		CHECK(!says("01a9c84f"), "and the digits stand beside it");
		stranger = nullptr;
	}
	/* THE PICTURE BOB CHOSE on his row, at a phone's width and at a desktop's, sec 2225, the
	 * rows left where they are; another contact keeps the initial. */
	{
		fzn_conversations_view w(node, nullptr);
		picture_node pictures;
		const QByteArray bob = QByteArray::fromHex(BOB);
		auto *tree = w.findChild<QTreeWidget *>();
		const auto on_row = [&](const char *who) {
			for (QTreeWidgetItemIterator it(tree); *it; ++it)
				if ((*it)->text(0).startsWith(who) && !(*it)->icon(0).isNull()) {
					const QImage i = (*it)->icon(0).pixmap(tree->iconSize()).toImage();

					return i.pixelColor(i.width() * 3 / 4, i.height() / 2);
				}
			return QColor();
		};

		pictures.add(bob, picture_bytes(QColor(0, 90, 0)));
		w.answer_binary(picture_node::answer, &pictures);
		w.resize(320, 600);
		w.show();
		CHECK(w.refresh() && w.flat() && on_row("bob").isValid() && on_row("bob") != QColor(0, 90, 0), "fixture: bob's initial");
		QTreeWidgetItem *const row = tree->topLevelItem(0);
		CHECK(picture_until([&]() { return on_row("bob") == QColor(0, 90, 0); }), "bob's picture did not come to his row");
		CHECK(tree->topLevelItem(0) == row, "a picture that came filled the list again under the hand");
		CHECK(on_row("dan").isValid() && on_row("dan") != QColor(0, 90, 0), "dan, who chose none, has no initial");
		w.resize(800, 600);
		app.processEvents();
		CHECK(!w.flat() && on_row("bob") == QColor(0, 90, 0), "a desktop's list shows no picture");
		/* A GROUP'S, sec 2265: its mark until an admin gives it one. */
		CHECK(on_row("family") != QColor(120, 0, 0), "fixture: the family's mark");
		pictures.add(QByteArray::fromHex(FAMILY), picture_bytes(QColor(120, 0, 0)));
		w.picture_event(QString());
		CHECK(picture_until([&]() { return on_row("family") == QColor(120, 0, 0); }), "the family's picture did not come to its row");
		pictures.add(bob, picture_bytes(QColor(0, 0, 120)));
		w.picture_event("bob");
		CHECK(picture_until([&]() { return on_row("bob") == QColor(0, 0, 120); }), "told of a change, his row kept the picture before it");
		CHECK(!pictures.on_window, "the pictures were asked for on the window's thread");
		w.picture_event("own");
		fzn_test_shot(&w, "conversations_view_faces");
		{
			const fzn_test_dark dark(true);

			app.processEvents();
			fzn_test_shot(&w, "conversations_view_faces_dark");
		}
		app.processEvents();
	}
	/* WHEN, WHOLE OR NOT SHOWN, with letters twice as large on a phone, sec 2370. */
	for (const int larger : { 1, 2 }) {
		const QFont was = app.font();
		QFont large = was;

		large.setPointSizeF(was.pointSizeF() * larger);
		app.setFont(large);
		fzn_conversations_view w([](void *, const char *line, char *reply, size_t cap) { return hebrew_node(line, reply, cap); }, nullptr);
		const QTreeWidget *const tree = w.findChild<QTreeWidget *>();

		w.resize(320, 640);
		w.show();
		app.processEvents();
		CHECK(w.refresh() && tree && tree->topLevelItemCount() == 4, "fixture: four conversations");
		app.processEvents();
		/* AT EVERY WIDTH, as it is the one where it has some of its room and not all that cuts it. */
		int wants = 0;
		for (QTreeWidgetItemIterator it(w.findChild<QTreeWidget *>()); *it; ++it)
			wants = qMax(wants, QFontMetrics((*it)->font(2)).horizontalAdvance((*it)->text(2)));
		bool whole = false;
		QStringList cut;
		for (int width = 320; width <= 900; width += 10) {
			w.resize(width, 640);
			app.processEvents();
			const int has = tree ? tree->columnWidth(2) : 0;
			whole |= has >= wants;
			if (has && has < wants)
				cut << QString("%1 of %2 px at %3").arg(has).arg(wants).arg(width);
		}
		CHECK(wants && whole && cut.isEmpty(), qPrintable(QString("with letters %1 times as large when is cut: %2").arg(larger).arg(cut.join(", "))));
		app.setFont(was);
		app.processEvents(); /* the other views here are laid out for it again */
	}
	/* A MEMBER WHOSE NAME RUNS TO THE LEFT, changed from the menu: asked for as they are called, and
	 * set apart only where it is shown. */
	{
		static QByteArray heard;
		fzn_conversations_view w(
		        [](void *, const char *line, char *reply, size_t cap) {
			        if (!strncmp(line, "remove member ", 14)) {
				        heard = line;
				        return (size_t)snprintf(reply, cap, "ok\n");
			        }
			        return hebrew_node(line, reply, cap);
		        },
		        nullptr);
		const QString noa = QString::fromUtf8(HEB_NOA), apart = QChar(0x2068) + noa + QChar(0x2069), out = "Remove: " + noa;
		QTreeWidget *const tree = w.findChild<QTreeWidget *>();
		int at = -1;

		w.show();
		CHECK(w.refresh() && tree, "fixture: the conversations are listed");
		for (int i = 0; tree && i < tree->topLevelItemCount(); i++)
			for (int k = 0; k < tree->topLevelItem(i)->childCount() || !k; k++)
				if (at < 0 && w.act(i, k, out))
					at = i * 100 + k;
		CHECK(at >= 0 && heard.isEmpty() && w.status().contains("Choose \"Remove: " + apart + "\" again to take " + apart + " out of "),
		      qPrintable("a member with a Hebrew name was not asked about: " + w.status()));
		CHECK(at >= 0 && w.act(at / 100, at % 100, out) && heard == "remove member " HEB_KEY_GROUP " " HEB_KEY_NOA,
		      qPrintable("a member was asked for by what their name is shown as: " + heard));
		/* AND FROM THE MENU ITSELF: what is shown is not what is done. */
		static QString offered, shown_as;
		offered.clear();
		tree->setCurrentItem(at >= 0 ? tree->topLevelItem(at / 100)->child(at % 100) ? tree->topLevelItem(at / 100)->child(at % 100) : tree->topLevelItem(at / 100) : nullptr);
		fzn_menu_set_exec([](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
			for (QAction *a : menu->findChildren<QAction *>())
				if (a->data().toString().startsWith("Remove: ") && a->data().toString().contains(QString::fromUtf8(HEB_NOA))) {
					offered = a->data().toString();
					shown_as = a->text();
				}
			return nullptr;
		});
		w.show_chosen_menu(QPoint(0, 0));
		fzn_menu_set_exec(nullptr);
		CHECK(offered == out && shown_as.contains(apart),
		      qPrintable("the menu offers \"" + offered + "\" and shows \"" + shown_as + "\""));
	}
	CHECK(0, "deliberate");
	failures--;
	fzn_test_shot(&v, "conversations_view");
	if (failures) {
		fprintf(stderr, "gui conversations_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui conversations_view_test: all %d checks passed\n", checks);
	return 0;
}
