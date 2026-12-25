/* load_view_test -- the hosts' load as drawn, at a desktop's width and a phone's. */
#include "../load_feed.h"
#include "../contrast.h"
#include "shot.h"

extern "C" {
#include "../../node/load_watch.h"
#include "../../wire/cmd.h"
#include "../../wire/status.h"
}

#include <QApplication>
#include <QImage>
#include <QLabel>
#include <QScrollArea>
#include <QScrollBar>
#include <QVBoxLayout>

#include <cstdio>
#include <cstring>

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

/* A NODE that has this machine's load, one older than it, and one that has not answered. */
static int asked, gone;

static int node(void *, const uint8_t *msg, size_t len, uint8_t *reply, size_t cap, size_t *reply_len)
{
	uint8_t sample[256];
	fzn_machine_cpu_t cpus[2] = {};
	fzn_machine_load_t l = {};
	size_t used = 0;
	auto frame = [&](const QByteArray &m) {
		if (used + 2 + (size_t)m.size() > cap)
			return;
		reply[used] = (uint8_t)(m.size() >> 8);
		reply[used + 1] = (uint8_t)m.size();
		memcpy(reply + used + 2, m.constData(), (size_t)m.size());
		used += 2 + (size_t)m.size();
	};
	auto row = [&](char host, int own, int state, const QByteArray &name, const QByteArray &s, int age, int waits = 0,
	               int visited = 0) {
		QByteArray m("\x1b\x81", 2);

		m += QByteArray(32, host);
		m += (char)own;
		m += (char)state;
		m += QByteArray(3, '\0') + (char)age;
		m += (char)waits;
		m += (char)visited;
		m += (char)name.size() + name;
		m += QByteArray(1, (char)(s.size() >> 8)) + (char)s.size() + s;
		frame(m);
	};

	asked++;
	if (gone)
		return FZN_RPC_ERR_SEND_FAILED;
	CHECK(len == 3 && msg[0] == FZN_CMD_TELEMETRY && msg[1] == 128 && msg[2] == 2, "the node is asked something else");
	cpus[0].busy = 30;
	cpus[1].number = 1;
	cpus[1].busy = FZN_MACHINE_LOAD_UNKNOWN;
	l.cpus = cpus;
	l.cpu_count = 2;
	l.load_100 = 150;
	l.total.busy = 30;
	l.memory = 4ull << 30;
	l.memory_used = 1ull << 30;
	const QByteArray s((const char *)sample, (int)fzn_load_sample_write(&l, sample, sizeof sample));
	row('a', 1, 1, "desk", s, 0);
	row('b', 0, 1, "nas", s, 100);
	row('c', 0, 2, "laptop", QByteArray(), 0);
	row('d', 0, 0, "phone", QByteArray(), 0);
	/* ASKED IN TURNS, its turn past and one to come; and a machine visited (sec 2053). */
	row('e', 0, 1, "mule", s, 100, 1);
	row('f', 0, 0, "spare", QByteArray(), 0, 1);
	row('g', 0, 1, "shop", s, 0, 0, 1);
	uint8_t ok[FZN_STATUS_LEN_MAX];
	frame(QByteArray((const char *)ok, (int)fzn_status_write(ok, sizeof ok, FZN_STATUS_OK, nullptr)));
	*reply_len = used;
	return FZN_RPC_OK;
}

static size_t no_lines(void *, const char *, char *, size_t) { return 0; }

/* FED by its node while it is seen, and only then. */
static void fed(void)
{
	QWidget window;
	auto *fills = new QVBoxLayout(&window);
	auto *v = new fzn_load_view(&window);
	fzn_load_feed *feed = new fzn_load_feed(v, no_lines, nullptr);
	auto *notice = v->findChild<QLabel *>();

	feed->client()->binary_answer = node;
	fills->addWidget(v);
	window.resize(360, 640);
	QApplication::processEvents();
	CHECK(asked == 0 && !feed->running(), "a view nobody has seen had the node ask every machine");
	window.show();
	for (int i = 0; i < 5; i++)
		QApplication::processEvents();
	CHECK(asked == 1 && feed->running() && v->hosts() == 7 && !notice->isVisible(), "a view on the screen is not fed");
	CHECK(v->said(0) == QStringLiteral("desk, load 1.50, processors 30%, memory 25%"), "this machine is not shown as it is");
	CHECK(v->said(1).contains(QStringLiteral("not heard for 100 second")), "a machine silent for long looks as if it were here");
	CHECK(v->said(2).startsWith(QStringLiteral("laptop, does not say")) && v->said(3) == QStringLiteral("phone, has not answered yet"),
	      "why a machine has no bars is not said");
	/* BETWEEN ITS TURNS, sec 2053: what it said last, with its age, and not grey. */
	CHECK(v->said(4).startsWith(QStringLiteral("mule, as it said 100 second"))
	              && v->said(4).endsWith(QStringLiteral(" ago, asked in turns, load 1.50, processors 30%, memory 25%")),
	      "a host between its turns was not shown as it last said, or was shown as silent");
	CHECK(v->said(5).startsWith(QStringLiteral("spare, not asked yet")), "a host whose turn has not come is said to be silent");
	CHECK(v->said(6) == QStringLiteral("shop (visited), load 1.50, processors 30%, memory 25%"), "a machine visited is not said to be");
	{
		QWidget *mule = nullptr;
		for (QWidget *w : v->findChildren<QWidget *>())
			if (w->accessibleName().startsWith(QStringLiteral("mule,")))
				mule = w;
		const QImage shot = mule ? mule->grab().toImage() : QImage();
		CHECK(mule && painted(shot, ROOM) > 100, "a host between its turns is drawn grey");
	}
	/* AND SAID IN WORDS THAT READ, dimmed: the palette's disabled colour
	 * was about 1.9 to 1 (fuzzypickles' a11y walk). Its darkest point is
	 * where the words are inked. */
	{
		QWidget *phone = nullptr;
		for (QWidget *w : v->findChildren<QWidget *>())
			if (w->accessibleName() == QStringLiteral("phone, has not answered yet"))
				phone = w;
		const QImage shot = phone ? phone->grab().toImage() : QImage();
		const QColor ground = v->palette().color(QPalette::Window);
		double most = 1.0;
		for (int y = 0; y < shot.height(); y++)
			for (int x = 0; x < shot.width(); x++)
				most = qMax(most, fzn_contrast(shot.pixelColor(x, y), ground));
		CHECK(phone && most >= FZN_CONTRAST_LEAST, "a machine that has not answered was said too faint to read");
	}
	fzn_test_shot(&window, "load_view_fed");
	/* THE NODE GONE: its last numbers grey, and why. */
	gone = 1;
	feed->asked();
	CHECK(v->hosts() == 7 && v->said(0).contains(QStringLiteral("not heard for")) && notice->isVisible()
	              && v->said(4).contains(QStringLiteral("not heard for"))
	              && notice->text() == QStringLiteral("The node did not answer."),
	      "with the node gone its last numbers stand as if they were new");
	gone = 0;
	feed->asked();
	CHECK(!notice->isVisible() && !v->said(0).contains(QStringLiteral("not heard")), "a node back is not seen to be");
	v->hide();
	for (int i = 0; i < 5; i++)
		QApplication::processEvents();
	CHECK(!feed->running(), "a hidden view has every machine measured still");
	const int before = asked;
	v->show();
	for (int i = 0; i < 5; i++)
		QApplication::processEvents();
	CHECK(feed->running() && asked == before + 1, "a view shown again is not fed again");
}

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
	fed();
	if (failures) {
		fprintf(stderr, "load_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("load_view_test: all %d checks passed\n", checks);
	return 0;
}
