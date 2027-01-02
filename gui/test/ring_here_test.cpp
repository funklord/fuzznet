/*
 * ring_here_test -- this device looked for by another of its person's, sec 2183, against a scripted
 * node: over the page and as large as it, by whom, the node told that it sounds or that it only
 * shows it, ended by the one button and by the asking device, the sound ended whatever the node
 * answers, and one that asks let do it no more (sec 2194). Nothing here opens a sound device.
 */
#include "../audio_device.h"
#include "../contrast.h"
#include "../hush.h"
#include "../ring_here.h"
#include "shot.h"

#include <QApplication>
#include <QElapsedTimer>
#include <QImage>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QScrollBar>
#include <QStringList>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                      \
	do {                                                                                   \
		checks++;                                                                      \
		if (!(cond)) {                                                                 \
			failures++;                                                            \
			fprintf(stderr, "  FAIL ring_here_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                              \
	} while (0)

#define LAPTOP "aaaaaaaaaaaaaaaa000000000000000000000000000000000000000000000001"
#define TABLET "bbbbbbbbbbbbbbbb000000000000000000000000000000000000000000000002"

static const char *rows = "0 0 0", *after = "0 0 0";
static int silent, refuse;
static QStringList told;

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (silent)
		return 0;
	if (!strcmp(line, "list ring 0"))
		return (size_t)snprintf(reply, cap, "ok %s\n", rows);
	told << QString::fromLatin1(line);
	if (!strcmp(line, "remove ring here") && refuse)
		return (size_t)snprintf(reply, cap, "error the store does not write\n");
	if (!strcmp(line, "remove ring here"))
		rows = "0 0 0";
	if (!strncmp(line, "set ring barred ", 16) && refuse)
		return (size_t)snprintf(reply, cap, "error the store does not write\n");
	if (!strcmp(line, "set ring barred " LAPTOP))
		rows = after;
	return (size_t)snprintf(reply, cap, "ok 1\n");
}

/* A KEY AS A PERSON PRESSES IT, to whatever has the focus. */
static void press(int key, const QString &text = QString())
{
	for (const QEvent::Type t : { QEvent::KeyPress, QEvent::KeyRelease }) {
		QKeyEvent e(t, key, Qt::NoModifier, text);

		if (QWidget *to = QApplication::focusWidget())
			(void)QApplication::sendEvent(to, &e);
	}
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);

	fzn_audio_no_devices = true;
	QWidget window;
	QStringList log, notices;
	int sounds = 0;
	bool can_sound = true;

	window.resize(320, 640);
	auto *page = new QPushButton(QStringLiteral("a page"), &window);
	page->setGeometry(0, 0, 320, 640);
	fzn_ring_here here(node, nullptr, &window);
	auto *end = here.findChild<QPushButton *>(QStringLiteral("ring_here_end"));
	here.on_sound([&](bool on) {
		sounds += on ? 1 : -1;
		return can_sound;
	});
	here.on_log([&](const QString &line) { log << line; });
	here.on_ringing([&](bool on, const QString &who) { notices << (on ? "on " : "off ") + who; });
	window.show();
	app.processEvents();

	CHECK(here.refresh() && !here.isVisible() && !here.ringing() && told.isEmpty(), "shown with nothing asking");
	/* ONE THIS DEVICE ASKS, and one that has ended, are not this device's ringing. */
	rows = "0 3 0 there," TABLET ",rings,90,-,-,-,0,tablet here," LAPTOP ",refused,500,-,-,-,0,laptop here," TABLET ",barred,0,-,-,-,0,-";
	CHECK(here.refresh() && !here.isVisible(), "shown for another's ringing, or one refused");

	rows = "0 1 0 here," LAPTOP ",told,113,-,-,-,0,Ana%27s%20laptop";
	int held = 0; /* what plays, sec 2321 */
	fzn_hush_add(&held, [&held]() { held++; });
	CHECK(here.refresh() && here.isVisible() && here.ringing() && here.sounding() && sounds == 1, "it did not ring");
	CHECK(held == 1, "what plays was not held for it");
	fzn_hush_remove(&held);
	CHECK(here.said() == "Ana's laptop is looking for this device. It ends by itself in 113 s.",
	      qPrintable("said: " + here.said()));
	CHECK(told == QStringList("set ring sounds") && notices == QStringList("on Ana's laptop") && log.size() == 1,
	      "the node was not told that it sounds, or the host that it rings");
	CHECK(here.geometry() == window.rect() && window.childAt(160, 20) != page, "the page is not covered whole");
	CHECK(end && end->isVisible() && end->height() >= 60 && end->hasFocus() && end->width() > 240,
	      "the button is not large, or not what Enter presses");
	/* AS IT IS DRAWN, at its top and its foot: a style may shade what its sheet names. */
	{
		const QImage drawn = end->grab().toImage();
		for (const int y : { 8, drawn.height() / 2, drawn.height() - 9 })
			CHECK(fzn_contrast(drawn.pixelColor(12, y), Qt::white) >= FZN_CONTRAST_LEAST, "the button's words do not read");
	}
	for (QWidget *w : here.findChildren<QWidget *>())
		CHECK(!w->isVisible() || (w->geometry().right() < 320 && w->geometry().bottom() < 640), "a part of it is cut at 320");
	CHECK(here.minimumSizeHint().width() <= 320, "it wants more than 320");
	/* AT A DESKTOP'S SIZE, and a page made since. */
	window.resize(1000, 700);
	auto *later = new QWidget(&window);
	later->setGeometry(0, 0, 1000, 700);
	later->show();
	QElapsedTimer t;
	t.start();
	while (t.elapsed() < 2000 && !(here.geometry() == window.rect() && here.isAncestorOf(window.childAt(500, 350) ? window.childAt(500, 350) : later)))
		app.processEvents(QEventLoop::AllEvents, 20);
	CHECK(here.geometry() == window.rect(), "it did not grow with the window");
	{
		QWidget *top = window.childAt(500, 20);
		CHECK(top == &here || here.isAncestorOf(top), "a page shown since is over it");
	}
	CHECK(end->width() <= 480 && qAbs(end->geometry().center().x() - 500) <= 2, "the button is a bar across a desktop's width");
	/* AS A PERSON SEES IT, at both widths: not fzn_test_shot, whose rule of small buttons this one
	 * breaks on purpose. */
	if (getenv("FZN_SHOT_DIR")) {
		const QString dir = QString::fromLocal8Bit(qgetenv("FZN_SHOT_DIR"));

		(void)window.grab().save(dir + "/ring_here-wide.png");
		window.resize(320, 640);
		app.processEvents();
		here.setGeometry(window.rect());
		(void)window.grab().save(dir + "/ring_here-320.png");
		window.resize(1000, 700);
		app.processEvents();
	}
	/* TOLD AGAIN while it lasts, each fifth second. */
	told.clear();
	for (int i = 0; i < 10; i++)
		(void)here.refresh();
	CHECK(told == QStringList({ "set ring sounds", "set ring sounds" }), qPrintable("told " + told.join(", ")));
	CHECK(sounds == 1, "the sound was begun again");
	/* TWO ASK. */
	rows = "0 2 0 here," LAPTOP ",rings,80,-,-,-,0,laptop here," TABLET ",rings,120,-,-,-,0,-";
	CHECK(here.refresh() && here.said() == "laptop and bbbbbbbbbbbbbbbb are looking for this device. It ends by itself in 2 min.",
	      qPrintable("two: " + here.said()));

	/* ENDED FROM THE ASKING DEVICE. */
	rows = "0 0 0";
	CHECK(here.refresh() && !here.isVisible() && sounds == 0 && notices.last().startsWith("off "), "it rings on, though nobody asks");

	/* ENDED BY THE BUTTON, still at once though the node refuses. */
	told.clear();
	rows = "0 1 0 here," LAPTOP ",told,120,-,-,-,0,laptop";
	refuse = 1;
	(void)here.refresh();
	end->click();
	CHECK(sounds == 0 && !here.sounding() && here.isVisible() && here.said().contains("was not told"),
	      qPrintable("a refusal is not said, or it sounds on: " + here.said()));
	told.clear();
	for (int i = 0; i < 5; i++)
		(void)here.refresh();
	CHECK(told == QStringList("set ring shown") && sounds == 0, "quiet, and the node still told that it sounds");
	refuse = 0;
	end->click();
	CHECK(!here.isVisible() && !here.ringing() && sounds == 0, "the button did not end it");

	/* NO MORE FROM ONE, sec 2194: a button for each that asks, below the large one and smaller; the
	 * one pressed is refused by its whole key, and the other rings on. */
	{
		const auto no = [&](int i) {
			for (auto *b : here.findChildren<QPushButton *>(QStringLiteral("ring_here_no_%1").arg(i)))
				if (!b->isHidden())
					return b;
			return (QPushButton *)nullptr;
		};

		window.resize(320, 640);
		rows = "0 2 0 here," TABLET ",rings,120,-,-,-,0,Tom%20%26%20Al here," LAPTOP ",rings,80,-,-,-,0,laptop";
		after = "0 2 0 here," TABLET ",rings,119,-,-,-,0,Tom%20%26%20Al here," LAPTOP ",barred,0,-,-,-,0,laptop";
		(void)here.refresh();
		app.processEvents();
		here.setGeometry(window.rect());
		app.processEvents();
		CHECK(no(0) && no(1) && !no(2) && no(0)->text() == "No more from Tom && Al" && no(1)->text() == "No more from laptop",
		      "who asks was not each offered to be refused");
		CHECK(no(0) && no(1) && no(0)->isVisible() && no(1)->isVisible() && no(0)->y() > end->geometry().bottom() + 10
		              && no(0)->height() < end->height() && no(1)->geometry().right() < 320 && no(1)->height() >= 30,
		      "what refuses one is not apart from what stops it, or is cut, or too small for a thumb");
		auto *said = here.findChild<QLabel *>(QStringLiteral("ring_here_after"));
		CHECK(said && said->isVisible() && said->text().contains("list of your devices") && said->text().contains("marked as lost")
		              && said->geometry().bottom() < 640 && said->height() >= said->heightForWidth(said->width()),
		      "where it is undone, and a stolen one marked, is not said, or cut");
		CHECK(end->hasFocus() && end->isDefault() && no(0) && !no(0)->isDefault(), "Enter is not the large button's");
		if (getenv("FZN_SHOT_DIR"))
			(void)window.grab().save(QString::fromLocal8Bit(qgetenv("FZN_SHOT_DIR")) + "/ring_here-two-320.png");
		told.clear();
		if (no(1))
			no(1)->click();
		CHECK(told.value(0) == "set ring barred " LAPTOP && here.ringing() && sounds == 1 && here.who() == "Tom & Al",
		      qPrintable("one refused, and the other's ring ended: " + told.join(", ")));
		app.processEvents();
		CHECK(no(0) && !no(1), "one refused is still offered");
		rows = "0 1 0 here," LAPTOP ",rings,80,-,-,-,0,laptop";
		after = "0 1 0 here," LAPTOP ",barred,0,-,-,-,0,laptop";
		(void)here.refresh();
		app.processEvents();
		refuse = 1;
		CHECK(no(0) && (no(0)->click(), here.isVisible()) && sounds == 0 && here.said().contains("not refused"),
		      qPrintable("a refusal that was not stored is not said: " + here.said()));
		refuse = 0;
		if (no(0))
			no(0)->click();
		CHECK(!here.isVisible() && !here.ringing() && sounds == 0, "the only one that asked, refused, and it stays");
		window.resize(1000, 700);
	}

	/* THE KEYBOARD goes round its own buttons, never to the page under it, and Enter is the button's
	 * that has the focus. */
	{
		QWidget desk;
		auto *under = new QLineEdit(&desk);
		fzn_ring_here over(node, nullptr, &desk);
		QStringList went;

		over.on_sound([](bool) { return true; });
		desk.resize(360, 640);
		desk.show();
		desk.activateWindow();
		app.processEvents();
		rows = "0 2 0 here," TABLET ",rings,120,-,-,-,0,tablet here," LAPTOP ",rings,80,-,-,-,0,laptop";
		after = "0 1 0 here," TABLET ",rings,119,-,-,-,0,tablet";
		(void)over.refresh();
		t.restart();
		while (t.elapsed() < 2200)
			app.processEvents(QEventLoop::AllEvents, 50);
		for (int i = 0; i < 4; i++) {
			went << (QApplication::focusWidget() ? QApplication::focusWidget()->objectName() : QString());
			press(Qt::Key_Tab, "\t");
		}
		CHECK(went == QStringList({ "ring_here_end", "ring_here_no_0", "ring_here_no_1", "ring_here_end" }) && !under->hasFocus(),
		      qPrintable("Tab went to " + went.join(", ")));
		press(Qt::Key_Tab, "\t"); /* the second */
		told.clear();
		press(Qt::Key_Return, "\r");
		CHECK(told.value(0) == "set ring barred " LAPTOP && over.ringing(), qPrintable("Enter on \"No more\" sent " + told.join(", ")));
		rows = "0 0 0";
		(void)over.refresh();
	}

	/* ONE STOPPED, and the node did not take it: the next that asks sounds, and is not told of the
	 * first. */
	{
		int heard = 0;
		fzn_ring_here over(node, nullptr, nullptr);

		over.on_sound([&](bool on) { return heard += on ? 1 : -1, true; });
		rows = "0 1 0 here," LAPTOP ",rings,120,-,-,-,0,laptop";
		refuse = 1;
		(void)over.refresh();
		(void)over.end();
		CHECK(!heard && over.said().contains("was not told"), "it was not quiet to begin with");
		rows = "0 2 0 here," LAPTOP ",rings,80,-,-,-,0,laptop here," TABLET ",told,120,-,-,-,0,tablet";
		told.clear();
		(void)over.refresh();
		CHECK(heard == 1 && over.sounding() && told.contains("set ring sounds") && !over.said().contains("was not told"),
		      qPrintable("the second one's ring is silent: " + over.said()));
		(void)over.refresh();
		CHECK(heard == 1, "begun again at each look");
		refuse = 0;
		(void)over.end();
	}

	/* AT TWICE THE LETTERS nothing is cut on a phone held upright, with two that ask; on its side it
	 * scrolls, and the large button is there without. */
	{
		const QFont was = QApplication::font();
		QFont twice = was;

		if (twice.pointSizeF() > 0)
			twice.setPointSizeF(twice.pointSizeF() * 2.0);
		else
			twice.setPixelSize(twice.pixelSize() * 2);
		QApplication::setFont(twice);
		for (const QSize &size : { QSize(360, 640), QSize(640, 360) }) {
			QWidget desk;
			fzn_ring_here over(node, nullptr, &desk);

			over.on_sound([](bool) { return true; });
			desk.resize(size);
			desk.show();
			rows = "0 2 0 here," TABLET ",rings,120,-,-,-,0,tablet here," LAPTOP ",rings,80,-,-,-,0,laptop";
			(void)over.refresh();
			t.restart();
			while (t.elapsed() < 200)
				app.processEvents(QEventLoop::AllEvents, 50);
			auto *scroll = over.findChild<QScrollArea *>();
			auto *said = over.findChild<QLabel *>(QStringLiteral("ring_here_after"));
			auto *stop = over.findChild<QPushButton *>(QStringLiteral("ring_here_end"));
			const QRect at(stop->mapTo(&over, QPoint(0, 0)), stop->size());
			const int more = scroll ? scroll->verticalScrollBar()->maximum() : -1;

			CHECK(said && said->height() >= said->heightForWidth(said->width()), "the words under the buttons are cut");
			CHECK(over.rect().contains(at), "the button that stops it is not in the window");
			/* UPRIGHT, what can be pressed is all in sight, and only words are scrolled to. */
			if (size.width() == 360) {
				for (const char *no : { "ring_here_no_0", "ring_here_no_1" }) {
					auto *b = over.findChild<QPushButton *>(QString::fromLatin1(no));

					CHECK(b && over.rect().contains(QRect(b->mapTo(&over, QPoint(0, 0)), b->size())), "one cannot be refused without scrolling");
				}
			}
			CHECK(more >= 0 && scroll->verticalScrollBar()->isVisible() == (more > 0), "what is out of sight cannot be scrolled to");
			if (getenv("FZN_SHOT_DIR"))
				(void)desk.grab().save(QString::fromLocal8Bit(qgetenv("FZN_SHOT_DIR"))
				                       + QString("/ring_here-twice-%1.png").arg(size.width()));
			rows = "0 0 0";
			(void)over.refresh();
		}
		QApplication::setFont(was);
	}

	/* SOMEBODY TYPING as it begins: their next words end nothing, and are typed nowhere unseen; once
	 * they pause, a space does. Then they go on where they were. */
	{
		QWidget desk;
		(void)new QPushButton("another", &desk); /* the first in the window's order, where Qt would put it */
		auto *line = new QLineEdit(&desk);
		fzn_ring_here over(node, nullptr, &desk);

		over.on_sound([](bool) { return true; });
		desk.resize(360, 640);
		desk.show();
		desk.activateWindow();
		line->setFocus();
		app.processEvents();
		press(Qt::Key_I, "I");
		rows = "0 1 0 here," LAPTOP ",told,113,-,-,-,0,laptop";
		told.clear();
		(void)over.refresh();
		t.restart();
		while (t.elapsed() < 2600) {
			press(Qt::Key_Space, " ");
			press(Qt::Key_A, "a");
			app.processEvents(QEventLoop::AllEvents, 100);
		}
		CHECK(over.ringing() && !told.contains("remove ring here"), "a space typed as it began ended the ring");
		CHECK(line->text() == "I", "what was typed went into the page under it");
		t.restart();
		while (t.elapsed() < 2200)
			app.processEvents(QEventLoop::AllEvents, 50);
		press(Qt::Key_Space, " ");
		CHECK(!over.ringing() && told.contains("remove ring here"), "after a pause the keyboard does not end it");
		CHECK(line->hasFocus(), "who was typing is not put back where they were");
	}

	/* NOTHING HERE CAN SOUND: shown, and said to be no more than that. */
	can_sound = false;
	told.clear();
	rows = "0 1 0 here," LAPTOP ",told,120,-,-,-,0,laptop";
	CHECK(here.refresh() && here.isVisible() && !here.sounding() && told == QStringList("set ring shown"), "said to sound, and does not");
	/* THE NODE GONE: it stops when its time is over all the same, by its own second hand. */
	rows = "0 1 0 here," LAPTOP ",told,2,-,-,-,0,laptop";
	(void)here.refresh();
	silent = 1;
	CHECK(!here.refresh() && here.isVisible(), "a node that does not answer ended it at once");
	t.restart();
	while (t.elapsed() < 6000 && here.isVisible())
		app.processEvents(QEventLoop::AllEvents, 50);
	CHECK(!here.isVisible(), "it stands for ever once the node is gone");
	silent = 0;

	/* ITS OWN SOUND, with no device to open: not said to sound. */
	{
		fzn_ring_here own(node, nullptr, nullptr);

		rows = "0 1 0 here," LAPTOP ",told,120,-,-,-,0,laptop";
		told.clear();
		CHECK(own.refresh() && !own.sounding() && told == QStringList("set ring shown"), "a test opened a sound device");
	}
	printf("ring_here_test: %d checks, %d failures\n", checks, failures);
	return failures != 0;
}
