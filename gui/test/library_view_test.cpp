/*
 * library_view_test -- the files the catalogue names, on a widget, sec
 * 1131, against a scripted node behind the ask callback: a file held here
 * and catalogued by another host, a file held only elsewhere, each with
 * where it is; the one not here asked for; the one here not asked for
 * again; what a person does on a file here (sec 1156) -- played through the
 * host's player, shared with every contact, a contact and a group and
 * taken back, saved, verified with a broken piece said, removed; the
 * library's duplicates (sec 1704) offered as a kind, each copy saying which
 * trumps it, and their page: the groups with each copy's size, what it is
 * and where, how far the looking has got, removing everywhere said and
 * confirmed before it is set, which copy is kept and how they are found;
 * and a node that does not answer.
 */

#include "../library_view.h"
extern "C" {
#include "../../node/library_binary.h"
#include "../../wire/cmd.h"
#include "../../wire/generated/files_local.h"
#include "../../wire/status.h"
}
#include "../fetch_watch.h"
#include "../metered_notice.h"
#include "find_keys.h"
#include "shot.h"
#include "sole_node.h"
#include "../duplicates_page.h"
#include "../space_view.h"
#include "../menu_exec.h"
#include "../rpc_ask.h"
#include "../open_way.h"

#include <QAccessible>
#include <QApplication>
#include <QCheckBox>
#include <QElapsedTimer>
#include <stdlib.h>
#include <QTimer>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QTreeWidget>
#include <QTemporaryDir>

#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int weighed; /* how often the library was weighed for the ticks */
static int checks, failures;

#define CHECK(cond, what)                                                                      \
	do {                                                                                   \
		checks++;                                                                      \
		if (!(cond)) {                                                                 \
			failures++;                                                            \
			fprintf(stderr, "  FAIL library_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                              \
	} while (0)

#define SONG "5050000000000000000000000000000000000000000000000000000000000001"
#define TALK "7070000000000000000000000000000000000000000000000000000000000002"
#define ME "cccc000000000000000000000000000000000000000000000000000000000003"
#define MOVIE "3030000000000000000000000000000000000000000000000000000000000004"

static int silent, broken, duplicated;
/* THE LIBRARY'S SETTINGS NOT READABLE, sec 2025: refused, not absent. */
static int settings_away;
/* SEC 2038: the talk's name as catalogued, and the bytes a copy of the song
 * opened is written with (none: nothing written, as before). */
static char talk_name[40] = "talk.webm";
static QByteArray song_bytes;
static QString song_copy;
/* THE ESTATE'S DUPLICATES SETTINGS, and the last line that changed one. */
static char dup_mode[64], dup_trump[64], dup_by[64], keep[64], set_said[200], talk_kept[8], song_kept[8];

static char *dup_cell(const char *key)
{
	return !strcmp(key, "library/duplicates") ? dup_mode
	       : !strcmp(key, "library/trump")    ? dup_trump
	       : !strcmp(key, "library/keep")     ? keep
	                                          : dup_by;
}
static char last[200];
static int removed, stopped, puts_asked;
/* THE MOVIE ARRIVING, sec 1493: three slices of it reached. */
#define MOVIE_REACHED (3u * FZN_RPC_LIBRARY_PLAY_MAX_SLICE)
static char shares[200] = "ok 0 0";
#define FAMILY "f0f0000000000000000000000000000000000000000000000000000000000009"
#define BOB "b0b0000000000000000000000000000000000000000000000000000000000001"

/* WHAT A FILE ADDED ASKED, sec 1485: its catalogue lines. */
static QStringList catalogued;
#define ADDED "add0000000000000000000000000000000000000000000000000000000000001"

/* A PUT A STEP AT A TIME (sec 1707): how often asked after, whether it
 * fails, how many begun, and what the view said as it ran. */
static int put_polls, put_bad, put_begun;
/* AN ADD THAT RUNS UNTIL STOPPED, and the cancel asked (sec 1710). */
static int put_forever;
static QString removed_put;
/* A CHECK IN SLICES (sec 1708): whether, how many asked, what was said. */
static int check_slices, check_asks, check_before, check_done_said;
static QStringList said_checking;
static QStringList said_adding;
/* THE SONG 68 MiB LONG, its export in parts (sec 1706): each part asked,
 * and what the view said as each came. */
static int song_big;
/* THE TALK ARRIVED, for an open waiting on it (sec 1991). */
static int talk_here;
/* WHAT THE NODE SAYS OF THE TALK as it comes (sec 2205). */
static const char *talk_file;
/* THE TALK LISTED among the files here (sec 2209). */
static int talk_listed;
static int song_alone;
static QStringList parts_asked, said_parts;
/* WHAT THE VIEW SAID AS ITS SECOND SLICE WAS ASKED FOR (sec 1705). */
static fzn_library_view *saving_view;
static QString said_saving;

/* LONG WORK'S END, waited for (sec 1710): the event loop spun until the
 * view is idle, 30 s at most. */
static void settle(fzn_library_view &v)
{
	QElapsedTimer t;

	t.start();
	while (v.working() && t.elapsed() < 30000)
		QCoreApplication::processEvents(QEventLoop::WaitForMoreEvents, 50);
}

static const char *song_claims = "ok 2 cccc000000000000 aaaa000000000000\n";

/* HOW LONG AGO the laptop was heard of, in seconds. */
static int laptop_heard;

static int on_mobile_data; /* sec 2400 */

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (silent)
		return 0;
	if (on_mobile_data && !strcmp(line, "get metered"))
		return (size_t)snprintf(reply, cap, "ok metered by=system system=yes program=unknown chosen=unknown wait limit=2097152 "
		                                    "waiting=12,734003200 there=0,0 asked=0\n");
	/* `get file ROOT OFFSET LENGTH PATH`: the song whole, the movie as far
	 * as it has arrived, written to PATH as fuzznetd writes a range. */
	{
		char hex[65], path[200];
		unsigned long long off, n;
		/* BY ROOT ONLY: an export's part names a whole reference, ROOT KEY
		 * LENGTH, whose digits would read here as numbers. */
		if (strlen(line) > 9u + 64u && line[9 + 64] == ' '
		    && sscanf(line, "get file %64s %llu %llu %199s", hex, &off, &n, path) == 4) {
			const bool movie = !strcmp(hex, MOVIE);
			/* THE PLAY CALL ALSO READS NEAR THE END, so the first ask is
			 * not the first slice: kept is what was said as one came. */
			if (movie && saving_view && saving_view->status().startsWith("Saving"))
				said_saving = saving_view->status();
			if (movie && off + n > MOVIE_REACHED)
				return (size_t)snprintf(reply, cap, "error the fetch has not reached that range yet\n");
			QFile out(QString::fromUtf8(path));
			/* A NEW FILE ONLY, as the node writes a range (sec 1570). */
			if (!out.open(QIODevice::WriteOnly | QIODevice::NewOnly))
				return (size_t)snprintf(reply, cap, "error no\n");
			out.write(QByteArray((int)n, movie ? 'm' : 's'));
			return (size_t)snprintf(reply, cap, movie ? "ok partial\n" : "ok whole\n");
		}
	}
	/* WHO CLAIMS EACH, sec 1497: the song this host and the laptop, a
	 * sibling; the talk a host this one does not know. */
	if (!strcmp(line, "get catalog " SONG))
		return (size_t)snprintf(reply, cap, "%s", song_claims);
	if (!strcmp(line, "get catalog " TALK))
		return (size_t)snprintf(reply, cap, "ok 1 bbbb000000000000\n");
	/* A CLAIMANT THAT IS NOT HEX: no answer to read. */
	if (!strcmp(line, "get catalog " MOVIE))
		return (size_t)snprintf(reply, cap, "ok 1 zzzz000000000000\n");
	/* A CONTACT WHOSE NAME HOLDS AN `&`, sec 2037: a menu's key mark. */
	if (!strcmp(line, "list contact 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 Tom%%20&%%20Jo," BOB "\n");
	if (!strcmp(line, "list sibling 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 aaaa%060d,-,1,%d,laptop\n", 0, laptop_heard);
	if (!strcmp(line, "get file " MOVIE))
		return (size_t)snprintf(reply, cap, "ok 400 1000 734003200 partial private 0\n");
	if (talk_here && !strcmp(line, "get reference " TALK))
		return (size_t)snprintf(reply, cap, "ok " TALK "%064d0000000000010000\n", 7);
	if (talk_file && !strcmp(line, "get file " TALK))
		return (size_t)snprintf(reply, cap, "%s", talk_file);
	if (talk_here && !strcmp(line, "get file " TALK))
		return (size_t)snprintf(reply, cap, "ok 10 10 40960 whole private 0\n");
	if (!strcmp(line, "remove file " SONG))
		removed++;
	if (!strcmp(line, "remove file " MOVIE))
		stopped++;
	if (!strncmp(line, "put file ", 9) || !strncmp(line, "add put ", 8))
		puts_asked++;
	/* A PUT A STEP AT A TIME, sec 1707: begun, asked after twice running,
	 * then done -- or failed, for bad.bin. What the view said as it ran is
	 * kept. */
	if (!strncmp(line, "add put ", 8)) {
		put_polls = 0;
		put_bad = strstr(line, "bad.bin") != nullptr;
		put_begun++;
		/* AN ID, sec 1709: rising, never 0. */
		return (size_t)snprintf(reply, cap, "ok %d\n", 1764000000 + put_begun);
	}
	if (!strncmp(line, "remove put ", 11)) {
		removed_put = QString::fromUtf8(line);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strncmp(line, "get put ", 8)) {
		if (atoi(line + 8) != 1764000000 + put_begun)
			return (size_t)snprintf(reply, cap, "ok none\n");
		if (put_forever)
			return (size_t)snprintf(reply, cap, "ok running 1 10 x.ogg\n");
		/* WAITING ITS TURN once, then running twice. */
		if (put_polls++ < 3) {
			if (saving_view)
				said_adding << saving_view->status();
			if (put_polls == 1)
				return (size_t)snprintf(reply, cap, "ok queued 2\n");
			return (size_t)snprintf(reply, cap, "ok running %d 10 x.ogg\n", 3 * (put_polls - 1));
		}
		if (put_bad)
			return (size_t)snprintf(reply, cap, "ok failed the store is full\n");
		return (size_t)snprintf(reply, cap, "ok done " ADDED "%064d%016x private\n", 0, 5u);
	}
	if (!strncmp(line, "put file ", 9)) {
		if (strstr(line, "bad.bin"))
			return (size_t)snprintf(reply, cap, "error the store is full\n");
		return (size_t)snprintf(reply, cap, "ok " ADDED "%064d%016x private\n", 0, 5u);
	}
	if (!strncmp(line, "add catalog " ADDED " ", 12 + 64 + 1)) {
		catalogued << QString::fromUtf8(line + 12 + 64 + 1);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	/* A SONG another host catalogued, held here too; A TALK held only by
	 * the host that catalogued it. */
	if (!strcmp(line, "list catalog 0")) {
		const size_t n = (size_t)snprintf(reply, cap,
		                        "ok 7 0 " MOVIE ",name,movie.mkv,bbbb000000000000 " SONG ",name,song.ogg,aaaa000000000000 " SONG
		                        ",kind,audio/ogg,aaaa000000000000 " SONG
		                        ",duration,185000,aaaa000000000000 " TALK
		                        ",name,%s,bbbb000000000000 " TALK
		                        ",kind,video/webm,bbbb000000000000 " TALK
		                        ",duration,5223000,bbbb000000000000\n", talk_name);
		/* THE SONG THIS HOST'S ALONE, sec 2205. */
		for (char *at = reply; song_alone && (at = strstr(at, "aaaa0000"));)
			memcpy(at, "cccc", 4);
		return n;
	}
	/* THE DUPLICATES, sec 1704: the song trumps the talk, by their sound. */
	if (duplicated && !strcmp(line, "list duplicates 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 sound," SONG "," TALK "\n");
	if (duplicated && !strcmp(line, "get duplicates"))
		return (size_t)snprintf(reply, cap, "ok 9 8 1 1 1 9000000\n");
	if (duplicated && !strcmp(line, "list duplicates copies 0")) {
		/* THE TALK KEPT BY A PERSON'S WORD trumps; else the song. */
		if (talk_kept[0])
			return (size_t)snprintf(reply, cap,
			                        "ok 2 0 " TALK "," TALK ",sound,9000000,186000,0,0,1,0,1,%s " SONG "," TALK
			                        ",sound,4194304,185000,0,0,-,1,2,-\n",
			                        talk_kept);
		return (size_t)snprintf(reply, cap,
		                        "ok 2 0 " SONG "," SONG ",sound,4194304,185000,0,0,-,1,2,%s " TALK "," SONG
		                        ",sound,9000000,186000,0,0,1,0,1,-\n",
		                        song_kept[0] ? song_kept : "-");
	}
	/* A PERSON'S WORD, sec 1705. */
	if (duplicated && !strncmp(line, "set duplicates kept ", 20)) {
		snprintf(set_said, sizeof set_said, "%s", line);
		snprintf(!strncmp(line + 20, TALK, 64) ? talk_kept : song_kept, 8, "%s", line + 20 + 65);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (duplicated && !strncmp(line, "remove duplicates kept ", 23)) {
		snprintf(set_said, sizeof set_said, "%s", line);
		(!strncmp(line + 23, TALK, 64) ? talk_kept : song_kept)[0] = '\0';
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	/* WHAT KEEPING WOULD FETCH, sec 2138: of music 3 MB, of everything 12, of the rest nothing. */
	if (!strncmp(line, "get weigh retention library/keep ", 33)) {
		weighed++;
		const unsigned long long more = !strcmp(line + 33, "music") ? 3145728ull : !strcmp(line + 33, "all") ? 12582912ull : 0ull;

		return (size_t)snprintf(reply, cap, "ok 6 1 0 0 1 1 1 1 1000 %llu 1000 %llu 0 0 0 0 0 10737418240 1073741824\n",
		                        1000ull + more, 1000ull + more);
	}
	/* ITS THREE SETTINGS, the estate's. */
	{
		char key[40];

		if (sscanf(line, "get schema %39s", key) == 1 && !strncmp(key, "library/", 8))
			return (size_t)snprintf(reply, cap, "ok %s,text,%s,1,64,-,-,-,a%%20setting\n", key,
			                        !strcmp(key, "library/keep") ? "host" : "estate");
		if ((sscanf(line, "get setting here %39s", key) == 1 || sscanf(line, "get setting estate %39s", key) == 1)
		    && !strncmp(key, "library/", 8) && settings_away)
			return (size_t)snprintf(reply, cap, "error the settings store is busy\n");
		if ((sscanf(line, "get setting here %39s", key) == 1 || sscanf(line, "get setting estate %39s", key) == 1)
		    && !strncmp(key, "library/", 8)) {
			const char *v = dup_cell(key);
			if (!*v)
				return (size_t)snprintf(reply, cap, "ok absent\n");
			return !strncmp(line, "get setting here", 16)
			               ? (size_t)snprintf(reply, cap, "ok %s 2 %s\n", !strcmp(key, "library/keep") ? "host" : "estate", v)
			               : (size_t)snprintf(reply, cap, "ok 2 %s\n", v);
		}
		if (!strncmp(line, "set setting estate library/", 27) && sscanf(line, "set setting estate %39s", key) == 1) {
			snprintf(dup_cell(key), 64, "%s", line + 19 + strlen(key) + 1);
			snprintf(set_said, sizeof set_said, "%s", line);
			return (size_t)snprintf(reply, cap, "ok\n");
		}
		if (!strncmp(line, "set setting host library/", 25) && sscanf(line, "set setting host %39s", key) == 1) {
			snprintf(dup_cell(key), 64, "%s", line + 17 + strlen(key) + 1);
			snprintf(set_said, sizeof set_said, "%s", line);
			return (size_t)snprintf(reply, cap, "ok\n");
		}
		if (sscanf(line, "remove setting host %39s", key) == 1 && !strncmp(key, "library/", 8)) {
			dup_cell(key)[0] = '\0';
			snprintf(set_said, sizeof set_said, "%s", line);
			return (size_t)snprintf(reply, cap, "ok\n");
		}
		if (sscanf(line, "remove setting estate %39s", key) == 1 && !strncmp(key, "library/", 8)) {
			dup_cell(key)[0] = '\0';
			snprintf(set_said, sizeof set_said, "%s", line);
			return (size_t)snprintf(reply, cap, "ok\n");
		}
	}
	if (!strcmp(line, "get identity"))
		return (size_t)snprintf(reply, cap, "ok %s %s\n", ME, ME);
	if (talk_listed && !strcmp(line, "list file 0"))
		return (size_t)snprintf(reply, cap, "ok 2 0 " SONG ",4194304 " TALK ",9017753\n");
	if (!strcmp(line, "list file 0"))
		return (size_t)snprintf(reply, cap, "ok 2 0 " SONG ",4194304 " MOVIE
		                                    ",734003200,fetching=400/1000\n");
	/* WHOM THE SONG IS SHARED WITH, as each act leaves it. */
	if (!strcmp(line, "get file " SONG " shares 0"))
		return (size_t)snprintf(reply, cap, "%s\n", shares);
	if (!strcmp(line, "set file " SONG " public"))
		snprintf(shares, sizeof shares, "ok 1 0 everyone");
	if (!strcmp(line, "grant file " SONG " bob"))
		snprintf(shares, sizeof shares, "ok 2 0 everyone contact," BOB ",bob");
	if (!strcmp(line, "grant file " SONG " @family"))
		snprintf(shares, sizeof shares, "ok 3 0 everyone contact," BOB ",bob group," FAMILY ",family");
	if (!strcmp(line, "revoke file " SONG " bob"))
		snprintf(shares, sizeof shares, "ok 2 0 everyone group," FAMILY ",family");
	if (!strcmp(line, "get reference " SONG))
		return (size_t)snprintf(reply, cap, song_big ? "ok " SONG "%064d0000000004400000\n"
		                                             : "ok " SONG "%064d0000000000400000\n", 7);
	if (song_big && !strncmp(line, "get file " SONG, 9 + 64) && line[9 + 64] != ' ') {
		unsigned long long off = 0, n = 0;
		if (sscanf(line + 9 + 144, " %llu %llu", &off, &n) == 2)
			parts_asked << QStringLiteral("%1+%2").arg(off).arg(n);
		if (saving_view)
			said_parts << saving_view->status();
		return (size_t)snprintf(reply, cap, "ok whole\n");
	}
	if (!strcmp(line, "get file " SONG))
		return (size_t)snprintf(reply, cap, "ok 4096 4096 4194304 whole private 0\n");
	if (!strncmp(line, "get file " SONG " check", sizeof("get file " SONG " check") - 1u)) {
		/* HOW FAR IT WAS SAID TO BE (sec 2189), which a node from before refuses. */
		const char *done = line + sizeof("get file " SONG " check") - 1u;

		if (*done && check_before)
			return (size_t)snprintf(reply, cap, "malformed get file ROOT [check]\n");
		check_done_said += *done != 0;
		/* A SLICE A REQUEST (sec 1708): checking twice, then the end. */
		if (check_slices && check_asks < 2) {
			if (saving_view)
				said_checking << saving_view->status();
			return (size_t)snprintf(reply, cap, "ok checking %d 4096\n", ++check_asks * 1000);
		}
		return (size_t)snprintf(reply, cap, broken ? "ok dropped 2\n" : "ok intact\n");
	}
	snprintf(last, sizeof last, "%s", line);
	/* A COPY TO OPEN, written as the node writes one (sec 2038). */
	if (!song_bytes.isEmpty() && !strncmp(line, "get file " SONG, 9 + 64) && strstr(line, "/open-")) {
		song_copy = QString::fromUtf8(strrchr(line, ' ') + 1);
		FILE *f = fopen(strrchr(line, ' ') + 1, "wbx");
		if (f) {
			fwrite(song_bytes.constData(), 1, (size_t)song_bytes.size(), f);
			fclose(f);
		}
	}
	return (size_t)snprintf(reply, cap, "ok\n");
}

/* A NODE THAT TELLS WHAT CHANGED, sec 2206: its own answers over a catalogue the test fills, which
 * a second view, new each time, reads whole. */
static fzn_node_catalog_t since_cat;
static fzn_library_log_t since_log;
static uint8_t since_me[32], since_other[32];
static int since_rows, since_lists;
static uint64_t since_groups = 1;
static bool since_grouped, since_silent;

static void since_say(const uint8_t *issuer, uint8_t fill, const char *name, const char *value, bool retract = false)
{
	static uint64_t seq = 1;
	fzn_catalog_assertion_t a;
	uint8_t root[32], body[1024];
	size_t len = 0;

	memset(root, fill, sizeof root);
	memset(&a, 0, sizeof a);
	a.name = (const uint8_t *)name;
	a.name_len = strlen(name);
	a.value = (const uint8_t *)value;
	a.value_len = strlen(value);
	a.attr_class = FZN_CATALOG_LABEL;
	a.scope = FZN_CATALOG_ESTATE;
	a.merge = FZN_CATALOG_DISTINCT;
	a.capability = FZN_CATALOG_CAP_HOLDER;
	a.live = !retract;
	if (retract)
		memcpy(body, name, len = strlen(name));
	else
		(void)fzn_catalog_attribute_encode(&a, body, sizeof body, &len);
	(void)fzn_node_catalog_take(&since_cat, issuer, root, seq++, retract ? FZN_CATALOG_RETRACT_KIND : FZN_CATALOG_ATTRIBUTE_KIND, body, len);
}

struct since_frames {
	uint8_t *out;
	size_t cap, used;
};

static int since_put(void *ctx, const uint8_t *msg, size_t len)
{
	auto *f = static_cast<since_frames *>(ctx);

	since_rows += len > 1 && msg[0] == FZN_CMD_FILES && msg[1] == FZN_FILES_LOCAL_OP_LIBRARY_ROW;
	if (f->used + 2u + len > f->cap)
		return 0;
	f->out[f->used++] = (uint8_t)(len >> 8);
	f->out[f->used++] = (uint8_t)len;
	memcpy(f->out + f->used, msg, len);
	f->used += len;
	return 1;
}

static int since_binary(void *, const uint8_t *msg, size_t len, uint8_t *reply, size_t cap, size_t *reply_len)
{
	since_frames f = { reply, cap, 0 };

	if (since_silent)
		return -1;
	if (len < 2u || msg[0] != FZN_CMD_FILES || msg[1] != FZN_FILES_LOCAL_OP_LIBRARY_SINCE) {
		uint8_t s[FZN_STATUS_LEN_MAX];

		(void)since_put(&f, s, fzn_status_write(s, sizeof s, FZN_STATUS_MALFORMED, "not here"));
		*reply_len = f.used;
		return 0;
	}
	(void)fzn_node_library_since(&since_cat, since_me, nullptr, nullptr, &since_log, 9u, since_groups, msg, len,
	                             since_put, &f);
	*reply_len = f.used;
	return 0;
}

static size_t since_node(void *, const char *line, char *reply, size_t cap)
{
	since_lists += !strncmp(line, "list duplicates", 15);
	if (since_grouped && !strcmp(line, "list duplicates 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 looks,%s,%s\n", QByteArray(32, 0x01).toHex().constData(),
		                        QByteArray(32, 0x02).toHex().constData());
	return (size_t)snprintf(reply, cap, "ok 0 0\n");
}

/* EVERY ROW, whatever its place: one new since is last, not where a first reading has it. */
static QStringList since_shown(const fzn_library_view &v)
{
	QStringList rows = v.rows();

	rows.sort();
	return rows << v.status();
}

static void since_tests()
{
	memset(since_me, 0xaa, sizeof since_me);
	memset(since_other, 0xbb, sizeof since_other);
	fzn_node_catalog_init(&since_cat);
	since_cat.touched = [](const uint8_t root[32], const uint8_t *, size_t) { fzn_library_log_note(&since_log, root); };
	for (uint8_t i = 1; i < 9; i++) {
		since_say(since_other, i, "name", QByteArray("file" + QByteArray::number(i)).constData());
		since_say(since_other, i, "kind", i < 5 ? "image/jpeg" : "audio/mpeg");
	}
	fzn_library_view v(since_node, nullptr);
	QTableWidget *table = v.findChild<QTableWidget *>();
	const auto as_new = [&v]() {
		fzn_library_view all(since_node, nullptr);
		const int rows = since_rows, lists = since_lists;

		all.answer_binary(since_binary, nullptr);
		bool same = all.refresh() && since_shown(v) == since_shown(all);
		QComboBox *mine = v.findChild<QComboBox *>(), *its = all.findChild<QComboBox *>();
		same = same && mine->count() == its->count();
		for (int i = 0; same && i < mine->count(); i++)
			same = mine->itemText(i) == its->itemText(i);
		if (!same)
			fprintf(stderr, "  changed:\n%s\n  whole:\n%s\n", qPrintable(since_shown(v).join('\n')),
			        qPrintable(since_shown(all).join('\n')));
		since_rows = rows;
		since_lists = lists;
		return same;
	};

	v.answer_binary(since_binary, nullptr);
	CHECK(v.refresh() && since_rows == 8 && table->rowCount() == 8 && as_new(), "the first asking was not every file");
	v.select(4);
	QTableWidgetItem *stays = table->item(4, 0);
	const QString chosen = stays->text();
	since_rows = since_lists = 0;
	CHECK(v.refresh() && !since_rows && !since_lists && table->item(4, 0) == stays && table->currentRow() == 4,
	      "a refresh that finds nothing new read files, or the duplicates, or made its rows again");
	/* TWO GONE from above the one chosen, one new of a new kind, one renamed. */
	for (const uint8_t i : { 1, 3 }) {
		since_say(since_other, i, "name", QByteArray("file" + QByteArray::number(i)).constData(), true);
		since_say(since_other, i, "kind", "image/jpeg", true);
	}
	since_say(since_other, 0x20, "name", "new.txt");
	since_say(since_other, 0x20, "kind", "text/plain");
	since_say(since_other, 7, "name", "file7", true);
	since_say(since_other, 7, "name", "seven");
	CHECK(v.refresh() && since_rows == 2 && !since_lists && table->rowCount() == 7 && as_new()
	              && table->item(table->currentRow(), 0)->text() == chosen,
	      "two files gone, one new and one renamed were not two rows, or the choice moved");
	/* AND WHILE SOMETHING IS LOOKED FOR, each that changed shown or not by it. */
	v.set_find(QStringLiteral("file"));
	since_say(since_other, 0x21, "name", "file33");
	since_say(since_other, 0x22, "name", "other");
	since_say(since_other, 8, "name", "file8", true);
	since_say(since_other, 8, "name", "eight");
	CHECK(v.refresh() && v.rows().filter(QStringLiteral("file")).size() == v.rows().size()
	              && v.status() == QStringLiteral("%1 of 9 files shown.").arg(v.rows().size()),
	      "a file new or renamed while something was looked for was shown or counted wrongly");
	v.set_find(QString());
	CHECK(as_new(), "the files were not all shown again");
	since_grouped = true;
	since_groups++;
	since_rows = since_lists = 0;
	CHECK(v.refresh() && !since_rows && since_lists && as_new(), "duplicates found since were not read, or files were");
	since_silent = true;
	CHECK(!v.refresh(), "a silent node was not said so");
	since_silent = false;
	CHECK(v.refresh() && as_new(), "the line said of a silent node stayed when it answered");
	fzn_library_log_forget(&since_log);
	CHECK(v.refresh() && as_new() && table->rowCount() == 9, "a node with more to say than it keeps was not read whole");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	/* QT's OWN FILE DIALOG, a widget the test can answer (sec 2025): a
	 * platform theme's native one -- GTK's on the NAS -- is out of its reach. */
	QCoreApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
	QApplication app(argc, argv);
	fzn_library_view v(node, nullptr);

	CHECK(v.refresh()
	              && v.rows() == QStringList({ "movie.mkv |  | 700.0 MB |  | arriving, 40%, from 1 host",
	                                           "song.ogg | audio/ogg | 4.0 MB | 3:05 | here, and on 1 other host",
	                                           "talk.webm | video/webm |  | 1:27:03 | on 1 host" }),
	      "the files were not listed with their kind, size, length and where they are");

	/* FINDING A FILE, sec 1207: by a word of its name or kind, any case, and
	 * by kind; kept across a refresh; a file hidden is not acted on. */
	CHECK(v.kinds() == QStringList({ "On one device or none (2)", "Every audio kind", "Every video kind", "audio/ogg", "video/webm", "What takes space here" }),
	      "the kinds offered were not the files' own, after every kind of each family");
	/* EVERY AUDIO KIND, sec 1493: the family's prefix, not one kind. */
	v.set_kind("audio/*");
	CHECK(v.rows().size() == 1 && v.rows()[0].startsWith("song.ogg"), "every audio kind did not show the audio");
	v.set_kind("");
	v.set_find("SONG");
	CHECK(v.rows().size() == 1 && v.rows()[0].startsWith("song.ogg") && v.status() == "1 of 3 files shown.",
	      "a file was not found by a word of its name, in another case");
	/* A FINDER'S KEYS, sec 1975: Down in the field goes into the table,
	 * to the first found, past rows the search hid. */
	{
		QLineEdit *find = fzn_test_finder(&v, QStringLiteral("Find a file"));
		QTableWidget *t = v.findChild<QTableWidget *>();

		if (t)
			t->setCurrentIndex(QModelIndex());
		fzn_test_press(find, Qt::Key_Down);
		CHECK(find && t && t->currentRow() >= 0 && t->item(t->currentRow(), 0)
		              && t->item(t->currentRow(), 0)->text().startsWith("song.ogg") && v.focusWidget() == t,
		      "Down in the finder did not go to the first found");
		v.hide();
	}
	v.set_find("video");
	CHECK(v.rows().size() == 1 && v.rows()[0].startsWith("talk.webm"), "a file was not found by its kind");
	v.set_find("");
	v.set_kind("video/webm");
	CHECK(v.rows().size() == 1 && v.rows()[0].startsWith("talk.webm"), "one kind was not shown alone");
	v.select(1);
	last[0] = '\0';
	CHECK(!v.play() && !v.remove() && !last[0], "a file hidden by the kind chosen was acted on");
	v.set_find("song");
	CHECK(v.rows().isEmpty() && v.status() == "No file matches.", "finding nothing was not said");
	v.set_find("");
	CHECK(v.refresh() && v.rows().size() == 1 && v.rows()[0].startsWith("talk.webm")
	              && v.status() == "1 of 3 files shown.",
	      "the kind chosen was lost on a refresh");
	v.set_find("");
	v.set_kind("");
	/* WHETHER EVERYTHING IS SAFE, sec 2205: in one look, and those that are not by themselves. */
	CHECK(v.rows().size() == 3 && v.status() == "2 of 3 files are on one device alone.",
	      "every file did not come back, or what is on one device alone was not said");
	v.set_kind("alone:");
	CHECK(v.rows().size() == 2 && v.rows()[0].startsWith("movie.mkv") && v.rows()[1].startsWith("talk.webm")
	              && v.status() == "2 of 3 files shown.",
	      "the files on one device alone were not shown by themselves");
	/* AND WHICH DEVICE, sec 2215: offered there, and by itself. */
	{
		static const char *const PAIRS[] = { MOVIE, "bbbb000000000000", TALK, "aaaa000000000000" };

		v.set_kind("");
		CHECK(!v.kinds().join('|').contains(" alone ("), "which device alone has a file was asked before anybody looked");
		sole_files = 2;
		sole_pairs = PAIRS;
		v.answer_binary(sole_binary, nullptr);
		v.set_kind("alone:");
		CHECK(v.rows().size() == 2 && v.kinds().contains("On laptop alone (1)") && v.kinds().contains("On this device alone (1)"),
		      "which device alone has the files was not offered");
		v.set_kind("alone:aaaa000000000000");
		CHECK(v.rows().size() == 1 && v.rows()[0].startsWith("talk.webm") && v.kinds().contains("On this device alone (1)"),
		      "the files on the laptop alone were not shown by themselves");
		sole_files = 0;
		sole_pairs = nullptr;
		v.answer_binary(nullptr, nullptr);
		v.set_kind("");
		CHECK(!v.kinds().join('|').contains(" alone ("), "the devices stayed offered among the kinds");
	}
	CHECK(v.minimumSizeHint().width() <= 320, "the finding row made the view wider than a 320 px screen");

	/* A KIND NO FILE HAS stays as it was asked for, sec 2205, and is not every kind. */
	v.set_kind("audio/flac");
	CHECK(v.rows().isEmpty() && v.refresh() && v.rows().isEmpty() && v.status() == "No file matches.",
	      "a kind no file has was shown as every kind");
	v.set_kind("");

	/* EVERY FILE SHOWN AT ONCE, sec 2205: shared, got, and removed only where another device
	 * has it. */
	{
		const QByteArray shares_were(shares);

		CHECK(v.count_all(fzn_library_view::FZN_LIBRARY_ALL_GET) == 1
		              && v.count_all(fzn_library_view::FZN_LIBRARY_ALL_SHARE) == 1
		              && v.count_all(fzn_library_view::FZN_LIBRARY_ALL_REMOVE) == 1,
		      "which of the files shown can be got, shared and removed");
		v.ask_all(fzn_library_view::FZN_LIBRARY_ALL_SHARE, "bob");
		CHECK(v.offered() == "Share the 1 file(s) shown with bob?" && v.confirm() && (settle(v), true)
		              && v.status() == "1 file(s) shared with bob.",
		      "the files shown were not shared together");
		v.set_find("song");
		CHECK(v.count_all(fzn_library_view::FZN_LIBRARY_ALL_GET) == 0, "a file not shown was to be got");
		v.set_find("");
		song_alone = 1;
		CHECK(v.refresh() && v.count_all(fzn_library_view::FZN_LIBRARY_ALL_REMOVE) == 0,
		      "a file no other device has was to be removed with the rest");
		song_alone = 0;
		(void)v.refresh();
		removed = 0;
		v.ask_all(fzn_library_view::FZN_LIBRARY_ALL_REMOVE, QString());
		CHECK(v.offered().startsWith("Remove this device's copy of 1 file(s), 4.0 MB? Each is on another device of yours.")
		              && !removed,
		      "making room was not asked first, or not how much it makes");
		CHECK(v.confirm() && (settle(v), true) && removed == 1 && v.status() == "1 file(s) removed from this device.",
		      "room was not made, or not said");
		removed = 0;
		/* THE ONLY OTHER COPY ON A LAPTOP NOT HEARD OF FOR LONG, sec 2216. */
		laptop_heard = 40 * 86400;
		v.ask_all(fzn_library_view::FZN_LIBRARY_ALL_REMOVE, QString());
		CHECK(v.confirm() && (settle(v), true) && !removed
		              && v.status() == "0 file(s) removed from this device. 1 stayed: no other device that has them was heard of for "
		                               "a month.",
		      "a copy went with the rest for one on a device silent for 40 days");
		laptop_heard = 29 * 86400;
		v.ask_all(fzn_library_view::FZN_LIBRARY_ALL_REMOVE, QString());
		CHECK(v.confirm() && (settle(v), true) && removed == 1, "a copy stayed though another device has it, heard of within the month");
		laptop_heard = 0;
		removed = 0;
		/* THE FILES THE QUESTION NAMED, sec 2209, whatever is shown by its answer: more are
		 * here by then, or the finder says something else, or the last is on no other. */
		v.ask_all(fzn_library_view::FZN_LIBRARY_ALL_SHARE, "bob");
		talk_listed = 1;
		CHECK(v.offered() == "Share the 1 file(s) shown with bob?" && v.refresh() && v.offered() == "Share the 1 file(s) shown with bob?"
		              && v.count_all(fzn_library_view::FZN_LIBRARY_ALL_SHARE) == 2,
		      "fixture: a second file came here while the first was asked about");
		CHECK(v.confirm() && (settle(v), true) && v.status() == "1 file(s) shared with bob.",
		      "a file that came after the question was shared with the one it was about");
		snprintf(shares, sizeof shares, "%s", shares_were.constData());
		talk_listed = 0;
		removed = 0;
		v.set_find("song");
		v.ask_all(fzn_library_view::FZN_LIBRARY_ALL_REMOVE, QString());
		v.set_find("talk");
		CHECK(v.confirm() && (settle(v), true) && removed == 1, "the file asked about was left, the finder saying another");
		v.set_find("");
		removed = 0;
		v.ask_all(fzn_library_view::FZN_LIBRARY_ALL_REMOVE, QString());
		song_alone = 1;
		CHECK(v.refresh() && v.confirm() && (settle(v), true) && !removed && !v.status().isEmpty(),
		      "a file on no other device by the time of the answer was removed");
		song_alone = 0;
		(void)v.refresh();
		snprintf(shares, sizeof shares, "%s", shares_were.constData());
	}	/* ALL THIS DEVICE KEEPS, sec 2301, in the files' place, and not asked again by a refresh. */
	{
		v.set_kind("space:");
		QListWidget *kept = v.space_page()->findChild<QListWidget *>();
		CHECK(!v.space_page()->isHidden() && kept && !kept->isHidden() && v.findChild<QTableWidget *>()->isHidden(),
		      "what takes space is not shown in the files' place");
		for (int i = 0; i < 50 && v.space_page()->busy(); i++)
			QApplication::processEvents(QEventLoop::AllEvents, 20);
		CHECK(v.refresh() && !v.space_page()->isHidden() && !v.space_page()->busy(), "a refresh of the library counted what takes space again");
		v.set_kind("");
		CHECK(v.space_page()->isHidden() && !v.findChild<QTableWidget *>()->isHidden(), "the files did not come back");
	}


	/* THE LIBRARY'S DUPLICATES, sec 1704: offered as a kind where there are
	 * any, showing the copies alone; each says which copy trumps. */
	duplicated = 1;
	CHECK(v.refresh() && v.kinds().value(1) == "Duplicates (1)", "the duplicates were not offered before the files' own kinds");
	/* THE PAGE, sec 1704, in the table's place. */
	v.set_kind("duplicates:");
	{
		fzn_duplicates_page *p = v.duplicates_page();
		CHECK(p && !p->isHidden() && p->rows() == QStringList({ "Sound alike: song.ogg, 2 files",
		                                                         "  song.ogg (kept) | 4.0 MB | OGG, 3:05, 181 kbit/s | here, and on 1 other",
		                                                         "  talk.webm | 8.6 MB | WEBM, 3:06, 387 kbit/s, lossless | on 1 device" }),
		      "the page did not show the group, the kept copy first, each with its size, what it is and where");
		if (p && failures)
			for (const QString &r : p->rows())
				fprintf(stderr, "    %s\n", r.toUtf8().constData());
		CHECK(p && p->status() == "8 of 9 media files looked at; 1 waiting on this device. 1 group; 1 copy could go (8.6 MB).",
		      "the page did not say how far the looking has got and what could go");
		if (p && failures)
			fprintf(stderr, "    status: %s\n", p->status().toUtf8().constData());
		/* A COPY CHOSEN, said whole under the tree -- what a phone's narrow
		 * columns leave out. */
		p->choose(2);
		CHECK(p->detail() == "talk.webm: 8.6 MB; WEBM, 3:06, 387 kbit/s, lossless; on 1 device. A copy of "
		                     "song.ogg, which is kept.",
		      "a copy chosen was not said whole under the tree");
		p->choose(0);
		CHECK(p->detail() == "These sound alike: the same recording, in other files.", "a group chosen did not say how");
		fzn_test_shot(&v, "library_view");
		v.set_narrow(true);
		{
			QTreeWidget *t = p->findChild<QTreeWidget *>();
			CHECK(t && t->isColumnHidden(1) && t->isColumnHidden(3) && !t->isColumnHidden(2),
			      "on a phone's width the size and where were not left to the line under the tree");
		}
		v.set_narrow(false);
		/* A GROUP FOLDED STAYS FOLDED across a refresh, sec 1736. */
		{
			QTreeWidget *t = p->findChild<QTreeWidget *>();

			if (t && t->topLevelItemCount())
				t->topLevelItem(0)->setExpanded(false);
			CHECK(t && t->topLevelItemCount() && v.refresh() && t->topLevelItemCount()
			              && !t->topLevelItem(0)->isExpanded(),
			      "a refresh opened a duplicates group the person had folded");
			if (t && t->topLevelItemCount())
				t->topLevelItem(0)->setExpanded(true);
		}
		/* REMOVING EVERYWHERE, said first and set only when confirmed. */
		set_said[0] = '\0';
		p->choose_mode(1);
		CHECK(!set_said[0] && p->mode() == 0
		              && p->notice().startsWith("Remove 1 copy (8.6 MB) from every device that holds it?"),
		      "choosing to remove set it at once, or did not say what would go");
		/* STILL ASKED AFTER THE HOST's REFRESH, sec 1734. */
		CHECK(v.refresh() && p->notice().startsWith("Remove 1 copy (8.6 MB) from every device that holds it?"),
		      "a refresh took the duplicates' question away before it was answered");
		CHECK(p->confirm() && !strcmp(set_said, "set setting estate library/duplicates remove") && p->mode() == 1,
		      "confirming did not set the estate's duplicates to remove");
		p->choose_mode(0);
		CHECK(!strcmp(set_said, "remove setting estate library/duplicates") && p->mode() == 0,
		      "listing again did not return the setting to its default");
		p->choose_trump(1);
		CHECK(!strcmp(set_said, "set setting estate library/trump smaller"), "keeping the smallest was not set");
		p->choose_trump(0);
		CHECK(!strcmp(set_said, "remove setting estate library/trump"), "keeping the best did not clear the order");
		p->tick_method(0, false);
		CHECK(!strcmp(set_said, "set setting estate library/duplicates-by sound looks"),
		      "finding them without the recording was not set");
		p->tick_method(1, false);
		set_said[0] = '\0';
		p->tick_method(2, false);
		CHECK(!set_said[0] && p->notice().startsWith("Duplicates are found one way at least"),
		      "the last way of finding them was taken away");
		p->tick_method(0, true);
		p->tick_method(1, true);
		CHECK(!strcmp(set_said, "remove setting estate library/duplicates-by"),
		      "every way ticked again did not clear the setting");
		/* SET ELSEWHERE SINCE THIS PAGE READ IT, sec 2440: one tick takes away one way,
		 * and not the other device's change with it. */
		snprintf(dup_by, sizeof dup_by, "recording sound");
		p->tick_method(1, false);
		CHECK(!strcmp(set_said, "set setting estate library/duplicates-by recording"),
		      "a tick took back what another device had set since");
		set_said[0] = '\0';
		snprintf(dup_by, sizeof dup_by, "looks");
		(void)p->refresh();
		snprintf(dup_by, sizeof dup_by, "sound");
		p->tick_method(2, false);
		CHECK(!strcmp(set_said, "set setting estate library/duplicates-by sound"),
		      "a way taken out elsewhere was put back");
		dup_by[0] = '\0';
		(void)p->refresh();
		/* A SETTING NOT READ IS NOT ITS DEFAULT, sec 2025: shown as every
		 * way, one tick wrote over the estate's "sound". */
		snprintf(dup_by, sizeof dup_by, "sound");
		settings_away = 1;
		(void)p->refresh();
		set_said[0] = '\0';
		p->tick_method(0, false);
		CHECK(!set_said[0] && p->notice().startsWith("Not changed: the setting could not be read"),
		      "a tick wrote over the ways of finding duplicates, which could not be read");
		p->choose_trump(1);
		CHECK(!set_said[0], "a choice wrote over which copy is kept, which could not be read");
		p->choose_mode(2);
		CHECK(!set_said[0], "a choice wrote over what is done with duplicates, which could not be read");
		settings_away = 0;
		(void)p->refresh();
		set_said[0] = '\0';
		dup_by[0] = '\0';
		(void)p->refresh();
		/* A PERSON'S WORD, sec 1705: the talk kept whatever the order says,
		 * said in its row; the word taken back; the song kept only, said
		 * first and given when confirmed. */
		p->choose(2);
		CHECK(p->keep() && !strcmp(set_said, "set duplicates kept " TALK " this")
		              && p->rows().value(1).startsWith("  talk.webm (kept, your choice) |"),
		      "keeping the talk was not asked, or not said in its row");
		p->choose(1);
		CHECK(p->keep() && !strcmp(set_said, "remove duplicates kept " TALK)
		              && p->rows().value(1).startsWith("  song.ogg (kept) |"),
		      "taking the word back was not asked, or the order did not choose again");
		p->choose(1);
		set_said[0] = '\0';
		CHECK(p->keep_only() && !set_said[0]
		              && p->notice().startsWith("Keep only song.ogg, and remove the other copy (8.6 MB) from every device"),
		      "keeping only one acted before it said what would go");
		/* THE NOTICE BESIDE WHAT RAISED IT (sec 1705): above Refresh, under
		 * the page's own buttons, while the page is shown. */
		{
			QPushButton *act = nullptr, *again = nullptr;

			v.resize(900, 600);
			v.show();
			QCoreApplication::processEvents();
			for (QPushButton *b : v.findChildren<QPushButton *>()) {
				if (b->text() == "Keep only this")
					act = b;
				if (b->text() == "Refresh")
					again = b;
			}
			CHECK(act && again && act->mapTo(&v, QPoint()).y() < again->mapTo(&v, QPoint()).y(),
			      "the notice was not beside the page's buttons, but past Refresh");
			v.hide();
		}
		CHECK(p->confirm() && !strcmp(set_said, "set duplicates kept " SONG " only")
		              && p->rows().value(1).startsWith("  song.ogg (kept; the others go) |"),
		      "keeping only the song was not asked when confirmed, or not said in its row");
		song_kept[0] = '\0';
		(void)p->refresh();
		CHECK(v.minimumSizeHint().width() <= 320, "the duplicates page made the view wider than a 320 px screen");
	}
	v.set_kind("");
	CHECK(v.duplicates_page()->isHidden() && v.rows().size() == 3, "leaving the duplicates did not bring the files back");
	/* WHAT THIS DEVICE KEEPS, sec 1473 as ticks (sec 1705): music and video
	 * set as the host's own words; everything stands for the rest, which
	 * wait; none clears it. */
	set_said[0] = '\0';
	v.tick_keep(0, true);
	CHECK(!strcmp(set_said, "set setting host library/keep music") && v.keeps(0), "keeping music was not set");
	/* NOT WHILE THE TICKS ARE HIDDEN, sec 2205: a node with a large library is held by it. */
	CHECK(v.refresh() && !weighed && v.keep_weighed().isEmpty(),
	      "each refresh had the whole library weighed for ticks nobody was shown");
	for (QCheckBox *box : v.findChildren<QCheckBox *>())
		if (box->text() == "This device keeps copies")
			box->setChecked(true);
	CHECK(v.keep_weighed() == QStringLiteral("Would be fetched: Music 3.0 MB, Everything 12.0 MB."),
	      "what each tick would fetch was not said under them (sec 2138)");
	v.tick_keep(1, true);
	CHECK(!strcmp(set_said, "set setting host library/keep music video"), "keeping music and video was not set");
	v.tick_keep(3, true);
	CHECK(!strcmp(set_said, "set setting host library/keep all") && v.keeps(3) && !v.keeps(0),
	      "everything did not stand for the rest");
	v.tick_keep(3, false);
	CHECK(!strcmp(set_said, "remove setting host library/keep") && !v.keeps(1),
	      "nothing kept did not clear the setting");
	CHECK(v.refresh() && !v.keeps(0) && !v.keeps(3), "the ticks did not show the setting as read again");
	/* SET ELSEWHERE SINCE THIS WINDOW READ IT, sec 2440: one tick adds its own word to what is there,
	 * a later build's word kept, and never writes the others as they stood here. */
	snprintf(keep, sizeof keep, "video books");
	v.tick_keep(0, true);
	CHECK(!strcmp(set_said, "set setting host library/keep music video books") && v.keeps(0) && v.keeps(1),
	      "a tick took back what another window had set since");
	snprintf(keep, sizeof keep, "music");
	v.tick_keep(1, false);
	CHECK(!strcmp(set_said, "set setting host library/keep music") && v.keeps(0) && !v.keeps(1),
	      "a tick taken out put back what another window had taken out");
	snprintf(keep, sizeof keep, "photos");
	v.tick_keep(1, true);
	CHECK(!strcmp(set_said, "set setting host library/keep video photos") && !v.keeps(0) && v.keeps(2),
	      "a tick put in put back what another window had taken out");
	v.tick_keep(1, false);
	v.tick_keep(2, false);
	/* WHAT THIS DEVICE KEEPS NOT READ IS NOT NOTHING, sec 2025: shown as
	 * nothing, one tick wrote "music" over "video". */
	snprintf(keep, sizeof keep, "video");
	settings_away = 1;
	(void)v.refresh();
	set_said[0] = '\0';
	v.tick_keep(0, true);
	CHECK(!set_said[0] && !v.keeps(0), "a tick wrote over what this device keeps, which could not be read");
	settings_away = 0;
	CHECK(v.refresh() && v.keeps(1) && !v.keeps(0), "fixture: what it keeps read again");
	keep[0] = '\0';
	(void)v.refresh();
	CHECK(v.select_root(QByteArray::fromHex(TALK))
	              && v.detail().contains("A copy of song.ogg, found by how it sounds; that one is kept"),
	      "a trumped copy did not say which copy trumps it");
	CHECK(v.select_root(QByteArray::fromHex(SONG))
	              && v.detail().contains("One of 2 copies found by how it sounds; this one is kept"),
	      "the copy that trumps did not say so");
	duplicated = 0;
	CHECK(v.refresh() && !v.kinds().value(0).startsWith("Duplicates") && v.rows().size() == 3,
	      "a node that does not look for duplicates was offered their page, or the files stayed hidden");
	v.select(-1);

	/* FILES ADDED FROM THIS MACHINE, sec 1485: stored, then catalogued by
	 * name and by the kind the system names; one refused, said so. */
	{
		QTemporaryDir dir;
		const QString tune = dir.filePath(QStringLiteral("tune.mp3")), bad = dir.filePath(QStringLiteral("bad.bin"));
		QFile f(tune), g(bad);
		CHECK(dir.isValid() && f.open(QIODevice::WriteOnly) && f.write("ID3\x04", 4) == 4 && g.open(QIODevice::WriteOnly),
		      "fixture: two files");
		f.close();
		g.close();
		saving_view = &v;
		said_adding.clear();
		put_begun = 0;
		CHECK(v.add_files({ tune }) == 1 && (settle(v), true) && catalogued.contains(QStringLiteral("name tune.mp3"))
		              && catalogued.contains(QStringLiteral("kind audio/mpeg"))
		              && v.status() == "Added 1 file to the library.",
		      "a file was not stored and catalogued by its name and kind, or not said");
		/* A STEP AT A TIME (sec 1707): begun, and how far said as it ran. */
		CHECK(put_begun == 1 && said_adding.value(1) == "Adding tune.mp3: waiting, 2 in line..."
		              && said_adding.value(2) == "Adding tune.mp3: 30%...",
		      "a file was not added a step at a time by its id, or its place and how far not said");
		if (failures)
			fprintf(stderr, "    %d | %s\n", put_begun, said_adding.join(",").toUtf8().constData());
		saving_view = nullptr;
		CHECK(v.add_files({ bad }) == 1 && (settle(v), true) && v.status() == "bad.bin was not added: the store is full",
		      "a file the store refused was not said so");
		/* AND THE REST GO ON, sec 2205: a folder's, one of which cannot be stored. */
		CHECK(v.add_folder(dir.path()) == 2 && (settle(v), true)
		              && v.status() == "Added 1 file to the library. bad.bin was not added: the store is full",
		      "one file that failed kept the rest of a folder out, or was not said");
		CHECK(v.add_folder(dir.path() + "/none") == 0 && v.status().startsWith("No file could be read in "),
		      "a folder with nothing in it was not said");
		/* THE VIEW LIVE WHILE IT ADDS, AND STOPPED (sec 1710): the window
		 * is not held -- the person chooses a row meanwhile -- Stop shows,
		 * and stopping cancels the put in the node by its id and says so. */
		{
			QPushButton *stop_button = nullptr;
			for (QPushButton *b : v.findChildren<QPushButton *>())
				if (b->text() == "Stop adding")
					stop_button = b;
			put_forever = 1;
			removed_put.clear();
			CHECK(v.add_files({ tune }) == 1, "fixture: an add begun");
			for (int i = 0; i < 6; i++)
				QCoreApplication::processEvents(QEventLoop::WaitForMoreEvents, 60);
			v.select(0);
			CHECK(v.working() && stop_button && stop_button->isVisibleTo(&v)
			              && v.add_files({ tune }) == 0 && v.status().startsWith("Other work runs here"),
			      "while a file was added the view was not live, Stop not shown, or a second add taken");
			v.stop();
			CHECK(!v.working() && !stop_button->isVisibleTo(&v)
			              && removed_put == QStringLiteral("remove put %1").arg(1764000000 + put_begun)
			              && v.status() == "Stopped adding tune.mp3; 0 files added before it.",
			      "stopping an add did not cancel its put by id, hide Stop, or say so");
			put_forever = 0;
		}
	}

	v.select(1);
	last[0] = '\0';
	CHECK(!v.fetch() && !last[0], "a file already here was asked for again");
	v.select(2);
	CHECK(v.fetch() && !strcmp(last, "fetch file " TALK) && v.status().contains("talk.webm"),
	      "the file held elsewhere was not asked for by its root");
	/* AND WHAT COMES OF IT, sec 2205: how far, that nothing comes and which device has it,
	 * and that it is here -- nothing was said after the asking. */
	{
		static fzn_gui_rpc rpc;
		QStringList said;

		fzn_gui_rpc_init(&rpc, node, nullptr);
		fzn_fetch_watch w(&v, &rpc.c, [&said](fzn_fetch_watch::kind k, const QString &line) {
			said << QString::number((int)k) + QLatin1Char(' ') + line;
		});
		w.set_silence(0);
		talk_file = "ok 0 10 40960 fetching private 0\n";
		w.follow(QByteArray::fromHex(TALK), "talk.webm");
		w.look();
		w.look();
		talk_file = "ok 4 10 40960 partial private 0\n";
		w.look();
		CHECK(w.following(), "a file still coming is followed no more");
		talk_file = "ok 10 10 40960 whole private 0\n";
		w.look();
		CHECK(!w.following()
		              && said == QStringList({ "1 Nothing of talk.webm is coming. It is on a host bbbb0000, and comes "
		                                       "once such a device can be reached.",
		                                       "0 Getting talk.webm: 40%...", "2 talk.webm is here." }),
		      "what came of a file asked for was not said, each once");
		if (failures)
			fprintf(stderr, "    %s\n", said.join("\n    ").toUtf8().constData());
		talk_file = nullptr;
	}
	/* AND CHOSEN BY A SCREEN READER, sec 1423: its double tap only selects;
	 * the row is made current, so "Get the file" asks for that one. */
	{
		QTableWidget *table = v.findChild<QTableWidget *>();
		QAccessibleInterface *iface = table ? QAccessible::queryAccessibleInterface(table) : nullptr;
		QAccessibleTableInterface *t = iface ? iface->tableInterface() : nullptr;
		QAccessibleInterface *cell = t ? t->cellAt(2, 0) : nullptr;
		QAccessibleActionInterface *act = cell ? cell->actionInterface() : nullptr;

		v.select(0);
		if (act)
			act->doAction(QAccessibleActionInterface::toggleAction());
		QCoreApplication::processEvents();
		last[0] = '\0';
		CHECK(act && v.fetch() && !strcmp(last, "fetch file " TALK),
		      "a file toggled as a screen reader toggles it was not the one asked for");
	}
	/* A REFRESH KEEPS THE CELL, not only the row: a person moving along a
	 * row by the keyboard was sent back to its first cell at every poll
	 * (fuzzypickles' a11y walk). */
	{
		QTableWidget *table = v.findChild<QTableWidget *>();

		if (table)
			table->setCurrentCell(2, 2);
		CHECK(table && v.refresh() && table->currentRow() == 2 && table->currentColumn() == 2,
		      "a refresh moved the current cell to the row's first");
	}

	v.select(0);
	last[0] = '\0';
	CHECK(!v.fetch() && !last[0], "a file on its way was asked for again");

	/* WHAT A PERSON DOES ON A FILE HERE, sec 1156. */
	QByteArray played;
	QString played_name;
	v.on_play([&played, &played_name](const QByteArray &root, const QString &name) {
		played = root;
		played_name = name;
	});
	/* A FILE CHOSEN BY ITS ROOT, sec 1500, as a host opens a search hit
	 * -- a find hiding it cleared first; a root not listed, refused. */
	{
		const QByteArray talk = QByteArray::fromHex(TALK);
		v.set_find("song");
		CHECK(v.select_root(talk) && v.chosen_root() == talk && v.rows().size() == 3,
		      "a file was not chosen by its root, with the find hiding it cleared");
		CHECK(!v.select_root(QByteArray(32, '\x01')) && v.chosen_root() == talk,
		      "a root not listed was chosen, or moved the choice");
	}
	/* HELD ONLY ELSEWHERE: shared and removed never; played, it is asked
	 * for and handed on at once (sec 1493). */
	v.select(2);
	CHECK(!v.share("") && !v.remove(), "a file held only elsewhere was shared or removed");
	CHECK(v.detail() == "Held by a host bbbb0000.", "a host this one does not know was not named by its key");
	CHECK(v.play() && played.size() == 32 && (uint8_t)played[0] == 0x70 && v.status().startsWith("Asked for talk.webm"),
	      "a file held only elsewhere was not asked for and handed to the host's player");
	played.clear();
	v.select(1);
	CHECK(v.play() && played.size() == 32 && (uint8_t)played[0] == 0x50 && played_name == "song.ogg",
	      "a file here was not handed to the host's player by its root and name");
	CHECK(v.share("") && v.shares() == QStringList({ "every contact" }) && v.status().contains("every contact"),
	      "sharing with every contact was not done and said");
	CHECK(v.share("bob") && v.share("@family") && v.shares() == QStringList({ "every contact", "bob", "@family" }),
	      "sharing with a contact and a group was not read back");
	CHECK(v.unshare("bob") && v.shares() == QStringList({ "every contact", "@family" })
	              && v.status() == "song.ogg is no longer shared with bob.",
	      "taking a share back was not done and said");
	last[0] = '\0';
	CHECK(v.save_to("/tmp/fzn-song.ogg") && (settle(v), true) && strstr(last, "get file " SONG) && strstr(last, "/tmp/fzn-song.ogg")
	              && v.status() == "Saved 4.0 MB to /tmp/fzn-song.ogg.",
	      "a file was not saved by its reference where asked");
	/* THE FILE CHOSEN WHEN SAVE OR SHARE WAS PRESSED, sec 2025: read after
	 * the dialog or the menu, the choice moved meanwhile -- by a poll, or a
	 * host following what plays -- was the one saved or offered. */
	{
		QPushButton *save = nullptr, *share = nullptr;
		bool dialog = false;
		for (QPushButton *b : v.findChildren<QPushButton *>()) {
			if (b->text() == "Save...")
				save = b;
			if (b->text() == "Share...")
				share = b;
		}
		QTemporaryDir where;
		const QString asked = where.filePath(QStringLiteral("song-asked.ogg"));
		v.select(1);
		QTimer poll;
		poll.setInterval(20);
		QObject::connect(&poll, &QTimer::timeout, [&]() {
			QWidget *modal = QApplication::activeModalWidget();
			auto *fd = qobject_cast<QFileDialog *>(modal);
			if (modal && !fd) { /* anything else asked -- an overwrite -- is a failure, not a wait */
				poll.stop();
				modal->close();
				return;
			}
			if (!fd)
				return;
			poll.stop();
			dialog = true;
			v.select(0); /* the movie, while the dialog is open */
			fd->selectFile(asked);
			/* AND ITS NAME TYPED: some Qt builds take the name field's text
			 * at accept, not the file selected (the NAS's). */
			if (auto *name = fd->findChild<QLineEdit *>(QStringLiteral("fileNameEdit")))
				name->setText(QFileInfo(asked).fileName());
			static_cast<QDialog *>(fd)->accept();
		});
		QTimer::singleShot(5000, &poll, [&poll]() {
			poll.stop();
			if (QWidget *w = QApplication::activeModalWidget())
				w->close();
		});
		last[0] = '\0';
		poll.start();
		if (save)
			save->click();
		settle(v);
		CHECK(dialog, "the file dialog Save opens was not reached");
		CHECK(strstr(last, "get file " SONG) && v.status() == "Saved 4.0 MB to " + asked + "." && v.chosen_root() == QByteArray::fromHex(SONG),
		      "the file saved was the one chosen while the dialog was open, not the one Save was pressed for");
		if (failures)
			fprintf(stderr, "    dialog %d, folder %d, status: %s\n", dialog, where.isValid(), qPrintable(v.status()));
		v.select(1);
		fzn_menu_set_exec([&v](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
			v.select(0); /* the movie, while the menu is open */
			for (QAction *a : menu->actions())
				if (a->text() == "With every contact")
					return a;
			return nullptr;
		});
		if (share)
			share->click();
		fzn_menu_set_exec(nullptr);
		CHECK(v.offered() == "Share song.ogg with every contact?",
		      "the file offered to share was the one chosen while the menu was open");
		/* THE VIEW GONE WHILE ITS MENU STOOD, as its page's host may close it
		 * from a poll: nothing shared, and the program goes on (sec 2182). */
		{
			auto *gone = new fzn_library_view(node, nullptr);
			QPushButton *its = nullptr;

			(void)gone->refresh();
			settle(*gone);
			gone->select(1);
			for (QPushButton *b : gone->findChildren<QPushButton *>())
				if (share && b->text() == share->text())
					its = b;
			fzn_menu_set_exec([&gone](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
				QAction *any = menu->actions().value(0);

				delete gone;
				gone = nullptr;
				return any;
			});
			last[0] = '\0';
			if (its)
				its->click();
			fzn_menu_set_exec(nullptr);
			CHECK(its && !gone && !strstr(last, "add share"), "the library closed under its menu, a file was shared all the same");
		}
		v.select(0);
		v.select(1);
	}
	/* OPENED AND SHARED BY ANOTHER PROGRAM, sec 1991: a copy of a file here
	 * written in the view's own folder under its name and handed to the
	 * host; Share among Share's choices only with the host's way; a file
	 * held elsewhere asked for and handed on once it is here. */
	{
		int handed = 0, how = 0;
		QString path, name;
		QPushButton *open = nullptr;

		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Open")
				open = b;
		fzn_on_open_file(nullptr);
		CHECK(open && open->isEnabled() && !v.open_file(FZN_OPEN_SHARE),
		      "Open was not offered on a file here, or Share was done with no host's way");
		fzn_on_open_file([&](int h, const QString &p, const QString &n) {
			handed++;
			how = h;
			path = p;
			name = n;
			return true;
		});
		CHECK(v.open_file(FZN_OPEN_VIEW) && (settle(v), true) && handed == 1 && how == FZN_OPEN_VIEW
		              && name == "song.ogg" && path.endsWith("/song.ogg") && path.contains("/open-")
		              && strstr(last, "get file " SONG) && v.status() == "Opened song.ogg.",
		      "a file here was not written to a copy of its name and handed to the host to open");
		CHECK(v.open_file(FZN_OPEN_SHARE) && (settle(v), true) && handed == 2 && how == FZN_OPEN_SHARE
		              && v.status() == "song.ogg handed on to share.",
		      "a file here, opened before, was not written again and handed on to share");
		v.select(2);
		last[0] = '\0';
		CHECK(v.open_file(FZN_OPEN_VIEW) && !strcmp(last, "fetch file " TALK) && v.open_waiting() && handed == 2
		              && v.status() == "Asked for talk.webm. It is opened when it arrives.",
		      "a file held elsewhere was not asked for to be opened when it arrives");
		CHECK(!v.open_landed() && v.open_waiting() && handed == 2, "a file not here yet was handed on");
		talk_here = 1;
		CHECK(v.open_landed() && (settle(v), true) && handed == 3 && name == "talk.webm" && !v.open_waiting()
		              && v.status() == "Opened talk.webm.",
		      "a file asked for to be opened was not handed on once it was here");
		talk_here = 0;
		/* A NAME THAT RUNS THE OTHER WAY is set apart from the words around it, sec 2370. */
		snprintf(talk_name, sizeof talk_name, "%s", "\xd7\xa1\xd7\xa8\xd7\x98");
		CHECK(v.refresh() && (v.select(2), true) && v.open_file(FZN_OPEN_VIEW)
		              && v.status() == "Asked for " + (QChar(0x2068) + QString::fromUtf8(talk_name) + QChar(0x2069))
		                                       + ". It is opened when it arrives.",
		      "a file's name in Hebrew was not set apart where it is said");
		talk_here = 1;
		CHECK(v.open_landed() && (settle(v), true) && handed == 4 && name == QString::fromUtf8(talk_name)
		              && v.status() == "Opened " + (QChar(0x2068) + name + QChar(0x2069)) + ".",
		      "a file named in Hebrew was handed on by other than its name, or not said with it set apart");
		talk_here = 0;
		handed = 3;
		/* NOTHING THAT WOULD RUN, sec 2038: a launcher by its name, not even
		 * asked for; a program by what its copy is, the copy gone; Save
		 * offered for each; a song still opened, and shared whatever it is. */
		snprintf(talk_name, sizeof talk_name, "%s", "talk.desktop");
		CHECK(v.refresh() && (v.select(2), true) && v.rows().value(2).startsWith("talk.desktop"), "the talk was not renamed");
		last[0] = '\0';
		CHECK(!v.open_file(FZN_OPEN_VIEW) && !last[0] && handed == 3 && !v.open_waiting()
		              && v.status() == "talk.desktop was not opened: it is a launcher, and opening it would run it. "
		                               "Save it, and run it yourself only if you trust whoever sent it."
		              && v.offered() == "talk.desktop was not opened: it is a launcher, and opening it would run it. "
		                                "Save it, and run it yourself only if you trust whoever sent it.",
		      "a launcher held elsewhere was asked for to be opened, or its refusal not said");
		snprintf(talk_name, sizeof talk_name, "%s", "talk.webm");
		CHECK(v.refresh(), "the talk was not named back");
		v.select(1);
		song_bytes = QByteArray("\x7f" "ELF\x02\x01\x01\x00", 8);
		CHECK(v.open_file(FZN_OPEN_VIEW) && (settle(v), true) && handed == 3
		              && v.status().startsWith("song.ogg was not opened: it is a program, and opening it would run it.")
		              && song_copy.endsWith("/song.ogg") && !QFile::exists(song_copy),
		      "a song.ogg holding a program was handed to the host to open, or its copy kept");
		CHECK(v.open_file(FZN_OPEN_SHARE) && (settle(v), true) && handed == 4 && how == FZN_OPEN_SHARE,
		      "a program was not handed on to share, which runs nothing");
		song_bytes = QByteArray("OggS\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00", 14);
		CHECK(v.open_file(FZN_OPEN_VIEW) && (settle(v), true) && handed == 5 && how == FZN_OPEN_VIEW
		              && v.status() == "Opened song.ogg.",
		      "a song was not handed to the host to open");
		song_bytes.clear();
		fzn_on_open_file(nullptr);
		v.select(1);
	}
	/* A LARGE FILE A PART A REQUEST (sec 1706): 68 MiB as thirty-four of 2, no part more than a
	 * slow card writes while a call waits (sec 2233), how much is out said between them, and
	 * the whole said at the end. */
	{
		const unsigned long long mib = 1024ull * 1024ull;
		QStringList in_twos;

		for (unsigned long long at = 0; at < 68u; at += 2u)
			in_twos << QStringLiteral("%1+%2").arg(at * mib).arg(2 * mib);
		song_big = 1;
		saving_view = &v;
		CHECK(v.save_to("/tmp/fzn-song-big.ogg") && (settle(v), true) && parts_asked == in_twos
		              && said_parts.value(1) == "Saving song.ogg: 2.0 MB of 68.0 MB..."
		              && v.status() == "Saved 68.0 MB to /tmp/fzn-song-big.ogg.",
		      "a large file was not saved a part a request, or how far it had got not said");
		if (failures)
			fprintf(stderr, "    %s | %s | %s\n", parts_asked.join(",").toUtf8().constData(),
			        said_parts.join(",").toUtf8().constData(), v.status().toUtf8().constData());
		/* STOPPED after its first part (sec 1710): said, nothing kept. */
		CHECK(v.save_to("/tmp/fzn-song-big.ogg") && (QCoreApplication::processEvents(), v.working())
		              && (v.stop(), !v.working()) && v.status() == "Stopped saving song.ogg; nothing was kept.",
		      "a save stopped part way was not said, or ran on");
		saving_view = nullptr;
		song_big = 0;
	}
	CHECK(v.verify() && (settle(v), true) && v.status() == "4096 pieces checked, every one whole.", "a whole file's check was not said");
	/* IN SLICES (sec 1708): how far said between them, every piece counted once. */
	check_slices = 1;
	saving_view = &v;
	CHECK(v.verify() && (settle(v), true) && check_asks == 2 && said_checking.value(1) == "Checking song.ogg: 1000 of 4096 pieces..."
	              && v.status() == "4096 pieces checked, every one whole.",
	      "a check in slices was not followed to its end, or how far said between, or its pieces miscounted");
	CHECK(check_done_said == 2, "how far a check was said to be was not told with the next ask");
	/* THE SAME OF A NODE FROM BEFORE, which knows no such word. */
	check_before = 1;
	check_asks = check_done_said = 0;
	CHECK(v.verify() && (settle(v), true) && check_asks == 2 && check_done_said == 0
	              && v.status() == "4096 pieces checked, every one whole.",
	      "a check in slices was not followed to its end at a node from before");
	check_before = 0;
	if (failures)
		fprintf(stderr, "    %d | %s | %s\n", check_asks, said_checking.join(",").toUtf8().constData(),
		        v.status().toUtf8().constData());
	/* STOPPED after its first slice (sec 1710): how far it got, said. */
	check_asks = 0;
	CHECK(v.verify() && (QCoreApplication::processEvents(), v.working()) && (v.stop(), !v.working())
	              && v.status() == "Stopped checking song.ogg after 1000 pieces.",
	      "a check stopped part way was not said, or ran on");
	saving_view = nullptr;
	check_slices = 0;
	broken = 1;
	CHECK(v.verify() && (settle(v), true) && v.status().contains("2 broken, dropped to be fetched again"),
	      "broken pieces were not said as dropped to be fetched again");
	/* THE CHOSEN FILE'S DETAIL: who holds it, and how much plays here. */
	CHECK(v.detail() == "Held by this host, laptop. Whole here, 4.0 MB.",
	      "the chosen file's holders by name, and how much plays here, were not said");
	/* SHARE'S MENU THROUGH THE HOST'S HOOK, sec 1511: the Share button
	 * opens no popup of Qt's when a host has its own, and the choice made
	 * there is asked inline as a click in the menu would be. */
	{
		bool hooked = false;
		QStringList offered;
		fzn_menu_set_exec([&hooked, &offered](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
			hooked = true;
			for (QAction *a : menu->actions())
				offered << a->text();
			return menu->actions().value(0);
		});
		QPushButton *share = nullptr;
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Share...")
				share = b;
		/* A POPUP OF QT'S, were one opened, closed rather than waited
		 * on: the test fails on it, it does not hang. */
		QTimer::singleShot(200, []() {
			if (QApplication::activePopupWidget())
				QApplication::activePopupWidget()->close();
		});
		if (share)
			share->click();
		fzn_menu_set_exec(nullptr);
		CHECK(share && hooked && v.offered().startsWith("Share song.ogg with every contact?"),
		      "Share's menu was not opened through the host's hook, or its choice not asked");
		CHECK(offered.contains("With Tom && Jo"),
		      "a contact's `&` was left for the menu to read as its key mark, and not shown");
		v.select(1);
	}
	/* A FILE ON ITS WAY STOPPED WHERE IT WAS ASKED FOR, sec 1812: Remove
	 * says "Stop getting it", asks, and removes the file by its root. */
	{
		QPushButton *rm = nullptr;
		v.select(0);
		for (QPushButton *b : v.findChildren<QPushButton *>())
			rm = b->text() == "Stop getting it" ? b : rm;
		CHECK(rm && rm->isEnabled(), "a file on its way was not offered to stop");
		v.ask_remove();
		CHECK(v.offered().startsWith("Stop getting movie.mkv?") && !stopped, "stopping did not ask first");
		CHECK(v.confirm() && stopped == 1 && v.status() == "Stopped getting movie.mkv.",
		      "a file on its way was not stopped by its root, or not said");
		v.select(1);
	}
	/* REMOVE ASKED INLINE FIRST, sec 1493: nothing done until confirmed. */
	QStringList notices;
	v.on_notice([&notices](const QString &line) { notices << line; });
	/* THE ONLY COPY SAID TO BE THE ONLY ONE, sec 2205, and not knowing said too. */
	song_claims = "ok 1 cccc000000000000\n";
	v.ask_remove();
	CHECK(v.offered() == "Remove song.ogg? None of your other devices has it: it will be gone.",
	      "the only copy of a file was offered to be removed as one of several");
	song_claims = "error no\n";
	v.ask_remove();
	CHECK(v.offered().contains("could not be read"), "who else has it was not read, and not said");
	song_claims = "ok 2 cccc000000000000 aaaa000000000000\n";
	v.ask_remove();
	CHECK(v.offered() == "Remove this device's copy of song.ogg? 1 other device(s) of yours have it." && !removed,
	      "remove did not ask inline before acting");
	/* THE OTHER COPY ON A LAPTOP IN A DRAWER, sec 2216: said, to the day. */
	laptop_heard = 40 * 86400 + 77;
	v.ask_remove();
	CHECK(v.offered().endsWith("None of them was heard of for 40 days; the last was laptop.") && !removed,
	      "the other copy is on a device not heard of for 40 days, and that was not said");
	laptop_heard = 0;
	v.ask_remove();
	/* STILL ASKED AFTER THE HOST's REFRESH, sec 1734: the question stays for
	 * the same file until the person answers or chooses another. */
	CHECK(v.refresh() && v.offered().startsWith("Remove this device's copy of song.ogg?") && !removed,
	      "a refresh took the question away before it was answered");
	CHECK(v.confirm() && removed == 1 && v.status() == "song.ogg is removed from this device."
	              && notices.contains("song.ogg is removed from this device."),
	      "removing this device's copy was not done on confirming, said, and told the host");
	/* THE QUESTION ANSWERED IS GONE (fuzzypickles' group week, item 6):
	 * "Share stuga.jpg with bo?" stood above "stuga.jpg is shared with bo." */
	CHECK(v.offered().isEmpty() && !v.confirm(), "a question answered was left standing above its answer");

	silent = 1;
	CHECK(!v.refresh() && v.status() == "The node did not answer.", "a silent node was not said so");

	/* THE PLAYABLE PART OF A FILE ARRIVING, saved private (sec 1493). */
	silent = 0;
	{
		const QString to = QDir::tempPath() + QStringLiteral("/fzn-library-test-%1.part").arg(getpid());
		int movie = -1;
		for (int r = 0; r < v.rows().size(); r++)
			if (v.rows()[r].startsWith("movie.mkv"))
				movie = r;
		v.select(movie);
		saving_view = &v;
		CHECK(!v.detail().contains("Held by"), "a claimant that is not hex was read as a host");
		CHECK(movie >= 0 && v.save_to(to) && (settle(v), true) && QFileInfo(to).size() == (qint64)MOVIE_REACHED
		              && QFileInfo(to).permissions() == (QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ReadUser | QFileDevice::WriteUser)
		              && v.status().contains("that has arrived"),
		      "the playable part of a file arriving was not saved, private, as far as it had come");
		CHECK(said_saving.startsWith("Saving movie.mkv: ") && said_saving.endsWith(" so far..."),
		      "a long save said nothing of how far it had got between its slices");
		saving_view = nullptr;
		/* OVER ONE THAT IS THERE, sec 2461, and the node goes silent: that one is as it was. */
		{
			QFile old(to);
			old.open(QIODevice::WriteOnly | QIODevice::Truncate);
			old.write("what was there");
			old.close();
			silent = 1;
			(void)v.save_to(to);
			settle(v);
			silent = 0;
			CHECK(old.open(QIODevice::ReadOnly) && old.readAll() == "what was there" && !v.status().startsWith("Saved"),
			      "a save that failed took the file with it that it was to replace");
		}
		QFile::remove(to);
	}
	/* A NAME TOO LONG FOR THE LIBRARY, refused before its bytes are stored. */
	{
		const int asked = puts_asked;
		CHECK(v.add_files({ QStringLiteral("/nonexistent/") + QString(300, QLatin1Char('n')) + QStringLiteral(".ogg") }) == 0
		              && v.status().contains("longer than the library keeps") && puts_asked == asked,
		      "a name too long was cut short or stored, not refused");
		CHECK(v.status().size() < 140 && v.status().contains("nnn...nnnnnnnn.ogg was not added"),
		      "a name too long was said whole, one word no line can wrap");
	}
	/* NARROW ON A PHONE: Kind, Size and Length dropped. */
	v.set_narrow(true);
	CHECK(v.narrow() && v.findChild<QTableWidget *>()->isColumnHidden(1) && v.findChild<QTableWidget *>()->isColumnHidden(3)
	              && !v.findChild<QTableWidget *>()->isColumnHidden(4),
	      "narrow did not drop Kind, Size and Length");
	/* PINNED BY THE HOST, sec 1506: a resize does not undo it. */
	v.resize(1000, 600);
	CHECK(v.narrow(), "a resize undid the narrow the host set");
	v.set_narrow(false);
	/* A NAME THAT LOOKS LIKE MARKUP, sec 1506: every label plain. */
	{
		bool rich = false;
		for (QLabel *l : v.findChildren<QLabel *>())
			rich |= l->textFormat() != Qt::PlainText;
		CHECK(!rich && !v.findChildren<QLabel *>().isEmpty(), "a label in the view could render markup");
	}
	since_tests();
	{
		/* WHAT WAITS FOR WI-FI, sec 2400, over the files, and nothing where nothing does. */
		fzn_library_view w(node, nullptr);
		auto *waits = static_cast<fzn_metered_line *>(w.findChild<QFrame *>("metered_line"));

		on_mobile_data = 1;
		CHECK(w.refresh() && waits && waits->text() == "12 file(s) wait for Wi-Fi, 700.0 MB in all." && !waits->isHidden()
		              && waits->action() == "Get them now",
		      "what waits for Wi-Fi was not said over the library");
		fzn_test_shots([]() {
			auto *one = new fzn_library_view(node, nullptr);
			(void)one->refresh();
			return one;
		}, "library_waits");
		on_mobile_data = 0;
		CHECK(w.refresh() && waits && waits->isHidden(), "a connection that is free kept the line over the library");
	}
	CHECK(0, "deliberate");
	failures--;
	if (failures) {
		fprintf(stderr, "gui library_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui library_view_test: all %d checks passed\n", checks);
	return 0;
}
