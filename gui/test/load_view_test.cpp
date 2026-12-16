/* load_view_test -- the hosts' load as drawn, at a desktop's width and a phone's. */
#include "../load_view.h"
#include "shot.h"

#include <QApplication>
#include <QImage>
#include <QLabel>
#include <QScrollArea>
#include <QScrollBar>

#include <cstdio>

static int checks, failures;

#define CHECK(cond, why)                                                              \
	do {                                                                          \
		checks++;                                                             \
		if (!(cond)) {                                                        \
			failures++;                                                   \
			fprintf(stderr, "  FAIL load_view_test.cpp:%d: %s\n", __LINE__, why); \
		}                                                                     \
	} while (0)

/* HOW MANY POINTS of `i` are exactly this colour. */
static int painted(const QImage &i, QRgb c)
{
	int n = 0;

	for (int y = 0; y < i.height(); y++)
		for (int x = 0; x < i.width(); x++)
			n += (i.pixel(x, y) & 0xffffffu) == (c & 0xffffffu);
	return n;
}

static const QRgb ROOM = qRgb(0x3a, 0x9d, 0x5d), BUSY = qRgb(0xd9, 0x9a, 0x1c), FULL = qRgb(0xd6, 0x45, 0x45);

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_load_view v;
	auto *notice = v.findChild<QLabel *>();
	auto *scroll = v.findChild<QScrollArea *>();
	QList<fzn_load_row> rows;
	fzn_load_row big, small;

	v.resize(700, 500);
	v.show();
	QApplication::processEvents();
	CHECK(notice->isVisible() && !notice->text().isEmpty() && v.hosts() == 0, "with no host nothing is said");

	big.key = QStringLiteral("00aa");
	big.name = QStringLiteral("ml350");
	big.load_100 = 2296;
	big.busy = 45;
	for (int i = 0; i < 24; i++)
		big.cpus << 45;
	big.memory = 48ull << 30;
	big.memory_used = 24ull << 30;
	small.key = QStringLiteral("00bb00bb00bb00bb00bb");
	small.memory = 8ull << 30;
	small.memory_used = 1ull << 30;
	rows << big << small;
	v.set_rows(rows);
	QApplication::processEvents();
	CHECK(v.hosts() == 2 && !notice->isVisible() && v.said(0) == QStringLiteral("ml350, load 22.96, processors 45%, memory 50%"),
	      "a host is not said with its load, its processors and its memory");
	CHECK(v.said(1) == QStringLiteral("00bb00bb00bb00bb, memory 13%"), "what a host does not say is made up, or it has no name at all");
	QImage now = v.grab().toImage();
	CHECK(painted(now, ROOM) > 2000 && !painted(now, BUSY) && !painted(now, FULL), "half at work is not drawn as having room");

	/* ONE PROCESSOR FULL, the memory nearly: the one bar, not all of them. */
	const int room_before = painted(now, ROOM);
	rows[0].cpus[7] = 100;
	rows[0].memory_used = 36ull << 30;
	v.set_rows(rows);
	QApplication::processEvents();
	now = v.grab().toImage();
	CHECK(painted(now, FULL) > 50 && painted(now, BUSY) > 500 && painted(now, ROOM) > 1000 && painted(now, ROOM) < room_before,
	      "one full processor and a memory filling up are not seen for what they are");
	fzn_test_shot(&v, "load_view");

	/* A CARD, and its memory. */
	fzn_load_card card;
	card.busy = 37;
	card.memory = 8ull << 30;
	card.memory_used = 2ull << 30;
	rows[0].cards << card;
	const int tall = scroll->widget()->sizeHint().height();
	v.set_rows(rows);
	QApplication::processEvents();
	CHECK(v.said(0).endsWith(QStringLiteral("Graphics 37%")) && scroll->widget()->sizeHint().height() > tall, "a graphics card has no place");

	/* NOT HEARD FROM: grey, with since when, and never idle. */
	rows[0].away_s = 300;
	rows[1].away_s = 30;
	v.set_rows(rows);
	QApplication::processEvents();
	now = v.grab().toImage();
	CHECK(v.said(0).contains(QStringLiteral("not heard for 5 minute")) && !painted(now, ROOM) && !painted(now, BUSY) && !painted(now, FULL),
	      "a host that is gone is drawn as if it were here");

	/* A PHONE'S WIDTH, and a machine of 256 processors: lines of them, none past the edge,
	 * and every one within the host's own height. */
	rows[0].away_s = rows[1].away_s = 0;
	rows[0].cpus.fill(100, 256);
	v.resize(320, 600);
	v.set_rows(rows);
	QApplication::processEvents();
	CHECK(scroll->horizontalScrollBar()->maximum() == 0 && scroll->widget()->width() <= 320, "a host runs past a phone's edge");
	now = scroll->widget()->grab().toImage();
	CHECK(painted(now, FULL) >= 256 * 8 * 10, "not every processor of 256 was drawn");
	fzn_test_shot(&v, "load_view_phone");

	/* ONE GONE FROM THE LIST, and then all. */
	rows.removeFirst();
	v.set_rows(rows);
	CHECK(v.hosts() == 1 && v.said(0).startsWith(QStringLiteral("00bb")), "the host taken out stayed");
	v.set_rows({});
	CHECK(v.hosts() == 0 && notice->isVisible() && v.said(0).isEmpty(), "an empty list says nothing");
	if (failures) {
		fprintf(stderr, "load_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("load_view_test: all %d checks passed\n", checks);
	return 0;
}
