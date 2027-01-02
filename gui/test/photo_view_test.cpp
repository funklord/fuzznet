/*
 * photo_view_test -- the photographs this user's hosts hold, on a widget,
 * sec 1450, answered in binary by the node's own node/library_binary.c over
 * a catalogue the test fills: three photographs over two months and one of
 * no time said, by month newest first, each with its camera, size and
 * place; a song that is no photograph; the one chosen read through the play
 * slices from media/test/fixture/photo.jpg and shown turned as its EXIF
 * orientation says (16 by 12, orientation 6, shown taller than wide); one
 * not here asked for rather than read; found by its camera; a silent node;
 * the view no wider than a 320 px screen; and a phone's video among them
 * (sec 1460), its size and length said, no thumbnail read and nothing
 * decoded, handed to the host's player; a thumbnail decoded from the
 * picture where the camera wrote none, and none from one past 16 MiB, whose
 * head alone is read (sec 1461); and a copy of a photograph another
 * trumps shown once (sec 1704). Run from the tree's root.
 */

#include "../photo_view.h"
#include "packed_picture.h"
#include "find_keys.h"
#include "font_scale.h"
#include "shot.h"
#include "../keep_place.h"

extern "C" {
#include "../../node/library_binary.h"
#include "../../node/library_log.h"
#include "../../wire/cmd.h"
#include "../../wire/generated/files_local.h"
#include "../../wire/status.h"
}

#include <QImageReader>
#include <QApplication>
#include <QLabel>
#include <QHeaderView>
#include <QLineEdit>
#include <QTreeWidget>
#include <QFile>
#include <QLocale>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                    \
	do {                                                                                 \
		checks++;                                                                    \
		if (!(cond)) {                                                               \
			failures++;                                                          \
			fprintf(stderr, "  FAIL photo_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                            \
	} while (0)

static fzn_node_catalog_t cat;
static uint8_t me[32], other[32];
static uint64_t seq = 1;
static int silent, ranges_read, duplicated;
static QByteArray jpeg, thumbed, big;
static size_t big_served;
static char last[300];

static void say(const uint8_t *issuer, uint8_t fill, const char *name, const char *value)
{
	fzn_catalog_assertion_t a;
	uint8_t root[32], body[1024];
	size_t len = 0;

	memset(root, fill, sizeof(root));
	memset(&a, 0, sizeof(a));
	a.name = (const uint8_t *)name;
	a.name_len = strlen(name);
	a.value = (const uint8_t *)value;
	a.value_len = strlen(value);
	a.attr_class = FZN_CATALOG_LABEL;
	a.scope = FZN_CATALOG_ESTATE;
	a.merge = FZN_CATALOG_DISTINCT;
	/* A PERSON'S WORD claims no holding, as the node makes it where the
	 * file is not held (sec 1715). */
	a.capability = strncmp(name, "said/", 5) ? FZN_CATALOG_CAP_HOLDER : FZN_CATALOG_CAP_NONE;
	if (fzn_catalog_attribute_encode(&a, body, sizeof(body), &len) != FZN_CATALOG_OK
	    || fzn_node_catalog_take(&cat, issuer, root, seq++, FZN_CATALOG_ATTRIBUTE_KIND, body, len)
	               != FZN_NODE_CATALOG_OK)
		fprintf(stderr, "photo_view_test: a claim was not taken\n");
}

/* THE BYTES HERE: the photographs filled 0x21 and 0x26, the fixtures
 * photo.jpg and photo_thumb.jpg; 0x28, photo.jpg run out to 17 MiB. */
static const QByteArray *bytes_of(uint8_t fill)
{
	return fill == 0x21 ? &jpeg : fill == 0x26 ? &thumbed : fill == 0x28 ? &big : nullptr;
}

/* WHICH ROWS CHANGED, sec 2206, as the node's own hook on its catalogue has them: `knows_since` 0
 * is a node from before, which answers that it knows no such asking. */
static fzn_library_log_t changes;
static int knows_since, rows_told, lists_told;
static uint64_t groups_now = 1;

static void touched(const uint8_t root[32], const uint8_t *, size_t) { fzn_library_log_note(&changes, root); }

static int file_here(void *ctx, const uint8_t root[32], uint64_t *length, int *whole, uint16_t *arriving)
{
	(void)ctx;
	if (!bytes_of(root[0]))
		return 0;
	*length = (uint64_t)bytes_of(root[0])->size();
	*whole = 1;
	*arriving = 0;
	return 1;
}

static int file_state(void *ctx, const uint8_t root[32], fzn_node_file_here_t *out)
{
	(void)ctx;
	if (!bytes_of(root[0]))
		return 0;
	out->held = out->total = 1;
	out->length = (uint64_t)bytes_of(root[0])->size();
	out->state = 2;
	return 1;
}

struct framing {
	uint8_t *out;
	size_t cap, used;
};

static int frame_one(void *ctx, const uint8_t *msg, size_t len)
{
	struct framing *f = (struct framing *)ctx;

	if (f->used + 2u + len > f->cap)
		return 0;
	f->out[f->used++] = (uint8_t)(len >> 8);
	f->out[f->used++] = (uint8_t)len;
	memcpy(f->out + f->used, msg, len);
	f->used += len;
	return 1;
}

static int frame_counted(void *ctx, const uint8_t *msg, size_t len)
{
	rows_told += len > 1 && msg[0] == FZN_CMD_FILES && msg[1] == FZN_FILES_LOCAL_OP_PHOTO_ROW;
	return frame_one(ctx, msg, len);
}

static int node_binary(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t cap, size_t *reply_len)
{
	struct framing f = { reply, cap, 0 };

	(void)ctx;
	if (silent)
		return -1;
	if (len >= 2u && msg[0] == FZN_CMD_FILES && msg[1] == FZN_FILES_LOCAL_OP_FILE)
		(void)fzn_node_file_binary(file_state, NULL, msg, len, frame_one, &f);
	else if (knows_since && len >= 2u && msg[0] == FZN_CMD_FILES && msg[1] == FZN_FILES_LOCAL_OP_LIBRARY_SINCE)
		(void)fzn_node_library_since(&cat, me, file_here, NULL, &changes, 7u, groups_now, msg, len, frame_counted, &f);
	else if (len >= 2u && msg[0] == FZN_CMD_FILES)
		(void)fzn_node_library_binary(&cat, me, file_here, NULL, msg, len, frame_one, &f);
	else {
		uint8_t s[FZN_STATUS_LEN_MAX];
		(void)frame_one(&f, s, fzn_status_write(s, sizeof(s), FZN_STATUS_MALFORMED, "not here"));
	}
	*reply_len = f.used;
	return 0;
}

static int fetches;

/* `get file ROOT OFFSET LENGTH PATH`: the fixture's range written to PATH. */
static int tag_lines; /* `set tag` and `remove tag` asked, sec 1718 */

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	char hex[65], path[200];
	unsigned long long off, n;

	(void)ctx;
	if (silent)
		return 0;
	fetches += !strncmp(line, "fetch file ", 11);
	if (sscanf(line, "get file %64s %llu %llu %199s", hex, &off, &n, path) == 4
	    && (!strncmp(hex, "2121", 4) || !strncmp(hex, "2626", 4) || !strncmp(hex, "2828", 4))) {
		const QByteArray &b = hex[1] == '1' ? jpeg : hex[1] == '6' ? thumbed : big;
		QFile out(QString::fromUtf8(path));
		/* A NEW FILE ONLY, as the node writes a range (sec 1570). */
		if (off > (unsigned long long)b.size() || !out.open(QIODevice::WriteOnly | QIODevice::NewOnly))
			return (size_t)snprintf(reply, cap, "error no\n");
		out.write(b.mid((int)off, (int)n));
		if (&b == &big)
			big_served += (size_t)b.mid((int)off, (int)n).size();
		ranges_read++;
		return (size_t)snprintf(reply, cap, "ok whole\n");
	}
	/* A PERSON'S WORD ON WHEN IT WAS TAKEN, sec 1718, said as the node
	 * says it: this host's `said/taken`, an empty one taking it back. */
	{
		char name[24], value[64];

		value[0] = '\0';
		if ((sscanf(line, "set tag %64s %23s %63s", hex, name, value) == 3
		     || sscanf(line, "remove tag %64s %23s", hex, name) == 2)
		    && strlen(hex) == 64) {
			tag_lines++;
			say(me, (uint8_t)QByteArray::fromHex(QByteArray(hex, 2))[0], (QByteArray("said/") + name).constData(),
			    value);
			return (size_t)snprintf(reply, cap, "ok\n");
		}
	}
	/* THE DUPLICATES, sec 1704: the Canon's photograph trumps a copy saved
	 * again smaller. */
	lists_told += !strncmp(line, "list duplicates", 15);
	if (duplicated && !strcmp(line, "list duplicates 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 looks,%s,%s\n", QByteArray(32, 0x21).toHex().constData(),
		                        QByteArray(32, 0x29).toHex().constData());
	snprintf(last, sizeof last, "%s", line);
	return (size_t)snprintf(reply, cap, "ok\n");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	QLocale::setDefault(QLocale(QLocale::English, QLocale::UnitedKingdom));
	QFile f(QStringLiteral("media/test/fixture/photo.jpg"));

	if (!f.open(QIODevice::ReadOnly)) {
		fprintf(stderr, "photo_view_test: no media/test/fixture/photo.jpg; run from the tree's root\n");
		return 1;
	}
	jpeg = f.readAll();
	big = jpeg + QByteArray(17 * 1024 * 1024, '\0');
	{
		QFile g(QStringLiteral("media/test/fixture/photo_thumb.jpg"));
		if (!g.open(QIODevice::ReadOnly)) {
			fprintf(stderr, "photo_view_test: no media/test/fixture/photo_thumb.jpg\n");
			return 1;
		}
		thumbed = g.readAll();
	}
	memset(me, 0xcc, sizeof(me));
	memset(other, 0xdd, sizeof(other));
	fzn_node_catalog_init(&cat);
	say(me, 0x21, "kind", "image/jpeg");
	say(me, 0x21, "taken", "2023-07-14T21:45:30");
	say(me, 0x21, "camera", "Canon EOS 5D");
	say(me, 0x21, "width", "16");
	say(me, 0x21, "height", "12");
	say(me, 0x21, "place", "67.8560000,20.2250000");
	say(other, 0x22, "kind", "image/jpeg");
	say(other, 0x22, "taken", "2023-07-02T08:00:00");
	say(other, 0x22, "camera", "OnePlus");
	say(other, 0x23, "kind", "image/jpeg");
	say(other, 0x23, "taken", "2025-12-31T23:59:58");
	say(other, 0x23, "place", "-33.8650000,-70.6500000");
	say(other, 0x24, "kind", "image/png");
	say(other, 0x24, "name", "scan.png");
	say(me, 0x26, "kind", "image/jpeg");
	say(me, 0x26, "taken", "2023-07-20T10:00:00");
	say(me, 0x27, "kind", "video/mp4");
	say(me, 0x27, "taken", "2023-07-21T09:00:00");
	say(me, 0x27, "width", "1920");
	say(me, 0x27, "height", "1080");
	say(me, 0x27, "duration", "12000");
	say(me, 0x28, "kind", "image/jpeg");
	say(me, 0x28, "name", "big.jpg");
	say(me, 0x25, "kind", "audio/mpeg");
	say(me, 0x25, "taken", "2020-01-01T00:00:00");

	fzn_photo_view v(node, nullptr);
	QByteArray played;
	v.answer_binary(node_binary, nullptr);
	v.on_play([&played](const QByteArray &root, const QString &) { played = root; });
	CHECK(v.refresh()
	              && v.rows() == QStringList({ "December 2025 (1) | ",
	                                           "  2025-12-31 23:59 |  |  | 33.8650° S, 70.6500° W | on 1 host",
	                                           "July 2023 (4) | ",
	                                           "  2023-07-21 09:00 |  | 1920 × 1080, 0:12 video |  | on 1 host",
	                                           "  2023-07-20 10:00 |  |  |  | here",
	                                           "  2023-07-14 21:45 | Canon EOS 5D | 16 × 12 | 67.8560° N, 20.2250° E | here",
	                                           "  2023-07-02 08:00 | OnePlus |  |  | on 1 host",
	                                           "When unknown (2) | ", "  scan.png |  |  |  | on 1 host",
	                                           "  big.jpg |  |  |  | here" }),
	      "the photographs were not listed by month newest first, with camera, size and place");
	if (failures)
		for (const QString &r : v.rows())
			fprintf(stderr, "    %s\n", r.toUtf8().constData());
	CHECK(v.status() == "6 photographs and 1 video.", "the count was not said");
	/* ONLY WHAT CHANGED ASKED FOR AND DRAWN, sec 2206: beside a view that asks for
	 * all of it, after each kind of change. */
	{
		fzn_photo_view d(node, nullptr);
		QTreeWidget *tree = d.findChild<QTreeWidget *>();
		const auto as_new = [&d]() {
			fzn_photo_view all(node, nullptr);
			const int were = rows_told, lists = lists_told;

			all.answer_binary(node_binary, nullptr);
			const bool same = all.refresh() && d.rows() == all.rows() && d.status() == all.status();
			if (!same)
				fprintf(stderr, "  changed:\n%s\n%s\n  whole:\n%s\n%s\n", qPrintable(d.rows().join('\n')),
				        qPrintable(d.status()), qPrintable(all.rows().join('\n')), qPrintable(all.status()));
			rows_told = were;
			lists_told = lists;
			return same;
		};

		knows_since = 1;
		cat.touched = touched;
		d.answer_binary(node_binary, nullptr);
		CHECK(d.refresh() && rows_told == 7 && as_new(), "the first asking was not answered with every photograph");
		QTreeWidgetItem *stays = tree->topLevelItem(1)->child(2);
		tree->setCurrentItem(stays);
		tree->topLevelItem(0)->setExpanded(false);
		rows_told = lists_told = 0;
		CHECK(d.refresh() && !rows_told && !lists_told && tree->topLevelItem(1)->child(2) == stays,
		      "a refresh that finds nothing new read rows, or the duplicates, or made them again");
		/* ONE NEW IN A MONTH OF ITS OWN, one new in one there is, one whose time changes. */
		say(other, 0x31, "kind", "image/jpeg");
		say(other, 0x31, "taken", "2024-02-03T04:05:06");
		say(other, 0x32, "kind", "image/jpeg");
		say(other, 0x32, "taken", "2023-07-15T00:00:00");
		say(other, 0x24, "taken", "2023-07-01T00:00:00");
		CHECK(d.refresh() && rows_told == 3 && !lists_told && as_new() && tree->currentItem() == stays
		              && !tree->topLevelItem(0)->isExpanded() && tree->topLevelItem(1)->isExpanded(),
		      "three photographs that changed were not three rows, each in its place, the choice and a folded "
		      "month kept");
		/* A COPY ANOTHER TRUMPS NOW leaves; and comes back. */
		say(other, 0x29, "kind", "image/jpeg");
		say(other, 0x29, "taken", "2022-01-01T00:00:00");
		CHECK(d.refresh() && as_new() && d.rows().contains("January 2022 (1) | "), "a new month was not shown last");
		duplicated = 1;
		groups_now++;
		rows_told = lists_told = 0;
		CHECK(d.refresh() && !rows_told && lists_told == 1 && as_new() && !d.rows().contains("January 2022 (1) | ")
		              && d.status().contains("1 more copy"),
		      "a copy found to be a duplicate stayed, or its month did");
		duplicated = 0;
		groups_now++;
		CHECK(d.refresh() && as_new() && d.rows().contains("January 2022 (1) | "),
		      "a copy no longer a duplicate did not come back");
		/* NO PHOTOGRAPH ANY MORE. */
		say(other, 0x31, "kind", "text/plain");
		say(other, 0x32, "kind", "text/plain");
		say(other, 0x29, "kind", "text/plain");
		CHECK(d.refresh() && as_new() && !d.rows().contains("February 2024 (1) | "),
		      "a file that is no photograph any more stayed");
		say(other, 0x24, "taken", "");
		(void)d.refresh();
		CHECK(as_new(), "a time taken back was not");
		fzn_library_log_forget(&changes);
		CHECK(d.refresh() && as_new(), "a node with more to say than it keeps was not read whole");
		silent = 1;
		CHECK(!d.refresh(), "a silent node was not said so");
		silent = 0;
		CHECK(d.refresh() && as_new(), "the count was not said again after a node was silent");
		knows_since = 0;
		cat.touched = nullptr;
	}

	/* THUMBNAILS, sec 1455: the three held here read -- jhead's showing the
	 * camera's own thumbnail; Pillow's, which has none, its picture decoded
	 * small (sec 1461); and one past 16 MiB showing none, its head alone
	 * read. None for one not here, nor for a video. */
	CHECK(v.read_thumbnails(10) == 3 && v.has_thumbnail(4) && v.has_thumbnail(5) && !v.has_thumbnail(9)
	              && !v.has_thumbnail(1) && !v.has_thumbnail(3) && big_served <= 1024u * 1024u,
	      "a thumbnail was not shown where the camera wrote one or the picture was small enough, or was where "
	      "it should not be");

	/* KEPT ACROSS A REFRESH, sec 2199, and not read again, those with none
	 * among them; and one step waits for the node once. */
	{
		const int were = ranges_read;

		CHECK(v.refresh() && v.has_thumbnail(4) && v.has_thumbnail(5) && !v.read_thumbnails(10) && ranges_read == were,
		      "a refresh took the small pictures away, or read them all again");
	}
	/* THOSE IN SIGHT ALONE where the view is shown, sec 2205. */
	{
		fzn_photo_view w(node, nullptr);
		QTreeWidget *tree = w.findChild<QTreeWidget *>();

		w.answer_binary(node_binary, nullptr);
		w.resize(400, 700);
		w.show();
		CHECK(w.refresh() && w.rows().size() == 10, "a second view was not filled");
		tree->collapseAll();
		CHECK(!w.read_thumbnails(10), "small pictures were read of photographs nobody saw");
		tree->expandAll();
		CHECK(w.read_thumbnails(10), "those in sight were not read");
	}
	/* EVERY ONE OF A MONTH, sec 2205: the two not here asked for, the video among them. */
	v.select(2);
	fetches = 0;
	CHECK(v.fetch(), "a month's photographs could not be asked for");
	for (int i = 0; i < 200 && fetches < 3 && !v.status().startsWith("Getting 3"); i++)
		QCoreApplication::processEvents(QEventLoop::WaitForMoreEvents, 20);
	CHECK(fetches == 2 && v.status() == "Getting 2 from your other devices.",
	      "a month was not asked for photograph by photograph, or not said");

	/* SHOWN, turned as its EXIF says: 16 by 12 at orientation 6 is shown
	 * taller than wide. */
	/* A CHOSEN MONTH KEPT ACROSS A REFRESH, sec 1487, as a host's poll
	 * would call it. */
	v.select(0);
	CHECK(v.refresh() && v.chosen_row() == 0, "a chosen month was dropped by a refresh");
	v.select(5);
	const QImage shown = v.shown_picture();
	{
		const int before = ranges_read;

		CHECK(v.refresh() && v.chosen_row() == 5 && !v.shown_picture().isNull() && ranges_read == before,
		      "the photograph shown was read again at a refresh");
	}
	CHECK(!shown.isNull() && ranges_read > 0 && shown.height() > shown.width(),
	      "the photograph chosen was not read and shown turned as it says");
	/* ONE NOT HERE is asked for, not read. */
	ranges_read = 0;
	v.select(1);
	CHECK(v.shown_picture().isNull() && !ranges_read && v.fetch(), "a photograph not here was read, or not asked for");
	v.select(5);
	CHECK(!v.fetch(), "a photograph here was asked for again");
	CHECK(!v.play() && played.isEmpty(), "a photograph was handed to a video's player");
	/* A VIDEO, chosen: nothing read or decoded, played through the host's
	 * player. */
	ranges_read = 0;
	v.select(3);
	CHECK(v.shown_picture().isNull() && !ranges_read && v.status() == "A video: \"Play\" plays it."
	              && v.play() && played == QByteArray(32, 0x27),
	      "a video was read to be shown, or not handed to the host's player");

	v.set_find("oneplus");
	CHECK(v.rows() == QStringList({ "July 2023 (4) | ", "  2023-07-02 08:00 | OnePlus |  |  | on 1 host" })
	              && v.status() == "1 of 7 shown.",
	      "a photograph was not found by its camera, in another case");
	v.set_find("");
	CHECK(v.rows().size() == 10, "every photograph did not come back");
	CHECK(v.minimumSizeHint().width() <= 320, "the view was wider than a 320 px screen");

	/* EACH PICTURE ONCE, sec 1704: a copy saved again smaller, held
	 * elsewhere, listed beside the photograph until the node says the
	 * photograph trumps it. */
	say(other, 0x29, "kind", "image/jpeg");
	say(other, 0x29, "taken", "2023-07-14T21:45:30");
	say(other, 0x29, "width", "8");
	say(other, 0x29, "height", "6");
	CHECK(v.refresh() && v.rows().size() == 11, "fixture: the copy not listed with no duplicates said");
	/* THE DATE OPEN FOR THE COPY, and the copy gone in the refresh that
	 * follows (sec 2025): closed and said, not left over another. */
	{
		int copy = -1;
		for (int i = 0; i < v.rows().size(); i++)
			if (v.rows().at(i).contains(QString::fromUtf8("8 \xc3\x97 6")))
				copy = i;
		v.select(copy);
		CHECK(copy >= 0 && v.open_date(), "fixture: the date open for the copy");
	}
	duplicated = 1;
	CHECK(v.refresh() && !v.date_open() && v.status().startsWith("The date being adjusted for "),
	      "the date stayed open for a photograph a refresh took away");
	/* The person reads it and goes on: the answer let go, as another act would. */
	for (QLabel *l : v.findChildren<QLabel *>())
		if (l->text() == v.status())
			fzn_keep_answer::drop(l);
	CHECK(v.refresh() && v.rows().size() == 10 && v.status().endsWith(". 1 more copy is in the library's duplicates."),
	      "a copy another trumps was listed again beside the photograph, or not said to be elsewhere");
	CHECK(v.status().startsWith("6 photographs and 1 video."), "the copy left out was counted among those shown");
	if (failures)
		fprintf(stderr, "    status: %s\n", v.status().toUtf8().constData());
	duplicated = 0;
	CHECK(v.refresh() && v.rows().size() == 11, "with no duplicates said, the copy stayed hidden");

	/* WHEN IT WAS TAKEN, ADJUSTED (sec 1718): a month is not a photograph;
	 * a scan said at no time given one, listed in its month; opened again
	 * at that time; the file's own taken back to, when unknown again. */
	v.select(8);
	CHECK(!v.open_date() && !v.date_open(), "a month's date was opened as a photograph's");
	v.select(9);
	CHECK(v.open_date() && v.date_open(), "a photograph's date did not open");
	CHECK(v.minimumSizeHint().width() <= 320, "adjusting a date made the view wider than 320 px");
	fzn_test_shot(&v, "photo_view_date");
	CHECK(fzn_test_past_phone(&v).isEmpty(), qPrintable("a photograph's date is wider than a phone with large letters: " + fzn_test_past_phone(&v)));
	v.set_date(QDateTime(QDate(2001, 5, 6), QTime(7, 8, 9)));
	tag_lines = 0;
	CHECK(v.save_date() && tag_lines == 1 && !v.date_open() && v.rows().value(8) == "May 2001 (1) | "
	              && v.rows().value(9) == "  2001-05-06 07:08 |  |  |  | on 1 host"
	              && v.status() == "Taken 2001-05-06 07:08, as every device lists it now.",
	      "a time taken given was not the person's word, listed in its month");
	if (failures)
		for (const QString &r : v.rows())
			fprintf(stderr, "    %s\n", r.toUtf8().constData());
	v.select(9);
	CHECK(v.open_date() && v.date_shown() == QDateTime(QDate(2001, 5, 6), QTime(7, 8, 9)),
	      "the time given was not what the date opened at");
	CHECK(v.use_files_date() && tag_lines == 2 && v.rows().value(8) == "When unknown (2) | ",
	      "the file's own time was not taken back to");
	/* THE DATE IS THE ONE OPENED FOR, sec 2025: adjusted for one, another
	 * chosen, and Save wrote the first's while the second was shown. */
	v.select(9);
	CHECK(v.open_date() && v.date_open(), "fixture: the date opened for the first");
	v.set_date(QDateTime(QDate(1999, 1, 2), QTime(3, 4, 5)));
	v.select(10);
	tag_lines = 0;
	CHECK(!v.date_open() && !v.save_date() && tag_lines == 0
	              && v.status().startsWith("The date being adjusted for ") && v.status().contains("was not saved"),
	      "the date adjusted for one photograph stayed open over another, and Save wrote it");
	/* OPEN ACROSS A REFRESH that keeps the photograph, it stays open. */
	v.select(9);
	CHECK(v.open_date() && v.refresh() && v.date_open(), "a refresh keeping the photograph closed its date");
	v.select(10);

	/* A GROUP FOLDED STAYS FOLDED across a refresh, sec 1736; the others
	 * open as before. */
	{
		QTreeWidget *t = v.findChild<QTreeWidget *>();

		if (t && t->topLevelItemCount() > 1)
			t->topLevelItem(0)->setExpanded(false);
		CHECK(t && t->topLevelItemCount() > 1 && v.refresh() && !t->topLevelItem(0)->isExpanded()
		              && t->topLevelItem(1)->isExpanded(),
		      "a refresh opened a group the person had folded");
		if (t && t->topLevelItemCount())
			t->topLevelItem(0)->setExpanded(true);
	}
	/* ON A PHONE'S WIDTH (sec 1705): when and by what camera alone. */
	{
		QTreeWidget *t = v.findChild<QTreeWidget *>();

		fzn_test_shot(&v, "photo_view");
		CHECK(v.findChild<QTreeWidget *>()->header()->sectionResizeMode(0) == QHeaderView::ResizeToContents,
		      "a window opened wide cuts every date off");
		v.set_narrow(true);
		CHECK(t && !t->isColumnHidden(0) && !t->isColumnHidden(1) && t->isColumnHidden(2) && t->isColumnHidden(3)
		              && t->isColumnHidden(4),
		      "on a phone's width the photographs kept columns past when and the camera");
		CHECK(t && t->header()->sectionResizeMode(0) == QHeaderView::ResizeToContents,
		      "on a phone's width when a photograph was taken was cut to its column's default width");
		v.set_narrow(false);
		CHECK(t && t->header()->sectionResizeMode(0) == QHeaderView::ResizeToContents
		              && t->header()->sectionResizeMode(2) == QHeaderView::ResizeToContents
		              && t->header()->sectionResizeMode(3) == QHeaderView::ResizeToContents,
		      "on a wide screen when, size or place was cut to its column's default width");
		v.set_narrow(true);
		v.set_narrow(false);
		CHECK(t && !t->isColumnHidden(3), "back on a wide screen the place stayed hidden");
	}

	/* A FINDER'S KEYS, sec 1975, last, as the photograph it shows is the
	 * person's answer kept: Down in the field goes into the tree, to
	 * the first found, its month; Return shows the month's first found
	 * photograph and says no returnPressed. */
	{
		QLineEdit *find = fzn_test_finder(&v, QStringLiteral("Find a photograph"));
		QTreeWidget *tree = v.findChild<QTreeWidget *>();
		int returned = 0;

		if (find)
			QObject::connect(find, &QLineEdit::returnPressed, [&returned]() { returned++; });
		v.set_find("oneplus");
		if (tree)
			tree->setCurrentItem(nullptr);
		fzn_test_press(find, Qt::Key_Down);
		CHECK(find && tree && tree->currentItem() && tree->currentItem()->text(0).startsWith("July 2023")
		              && v.focusWidget() == tree,
		      "Down in the finder did not go to the first found");
		if (tree)
			tree->setCurrentItem(nullptr);
		fzn_test_press(find, Qt::Key_Return);
		CHECK(tree && tree->currentItem() && tree->currentItem()->parent()
		              && tree->currentItem()->text(1) == "OnePlus" && !returned,
		      "Return in the finder did not show the first photograph found");
		v.set_find("");
		v.hide();
	}
	/* A LARGE ONE BESIDE THE WINDOW, sec 2196, and what is a phone's own kind, or
	 * not whole, said for what it is: in a view that has asked for none, as the word that one
	 * asked for has not come is said in the same line while a large one is being drawn. */
	{
		fzn_photo_view w(node, nullptr);

		w.answer_binary(node_binary, nullptr);
		CHECK(w.refresh(), "a view for the large ones was not filled");
		const QByteArray was = jpeg;
		const auto shown = [&w](const QByteArray &as) {
			QElapsedTimer t;

			jpeg = as;
			w.select(0);
			w.select(5);
			const bool at_once = w.status() != "Reading it...";
			for (t.start(); w.status() == "Reading it..." && t.elapsed() < 60000;)
				QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
			return at_once;
		};
		QImage large(6000, 4000, QImage::Format_RGB32), tall(1080, 26400, QImage::Format_RGB32);

		large.fill(Qt::blue);
		tall.fill(Qt::white);
		const QByteArray large_whole = fzn_test_saved(large, "JPG", true);
		CHECK(!shown(large_whole) && w.shown_picture().width() > 100 && w.status().isEmpty(),
		      "a photograph of 24 million pixels was decoded on the window's thread, or not shown");
		(void)shown(fzn_test_saved(tall, "PNG"));
		CHECK(w.shown_picture().height() > 100 && w.status().isEmpty(), "a tall screenshot was not shown");
		(void)shown(large_whole.left(large_whole.size() / 2));
		CHECK(w.status().contains("damaged"), "a photograph cut short was not said to be damaged");
		(void)shown(QByteArray("\0\0\0\x18" "ftypheic", 12) + QByteArray(100, '\0'));
		/* WHERE THE DESKTOP READS THEM, as kimageformats does, one of nothing but its
		 * name is one that cannot be read. */
		CHECK(w.shown_picture().isNull()
		              && w.status().contains(QImageReader::supportedImageFormats().contains("heic") ? "could not be shown" : "HEIC"),
		      "a HEIC was not said to be one");
		jpeg = was;
	}

	silent = 1;
	CHECK(!v.refresh() && v.rows().size() == 11, "a node that does not answer cleared the photographs");

	fzn_node_catalog_free(&cat);
	if (failures) {
		fprintf(stderr, "gui photo_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui photo_view_test: all %d checks passed\n", checks);
	return 0;
}
