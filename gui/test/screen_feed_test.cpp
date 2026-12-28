/*
 * screen_feed_test -- this device's screen as a stream of pictures, fuzznet
 * sec 2182. Where there is no screen to capture none is offered. A REAL
 * CAPTURE is of a display of the test's own: it starts an Xvfb, if there is
 * one, and itself on it, never the desktop's -- the pictures are of what is
 * drawn there, and stop with `stop`. THE LOCK is asked over a D-Bus of the
 * test's own, on which the test is the screen saver. What there is no program
 * for is said, and not taken for passed.
 */
#include "../screen_feed.h"
#include "own_display.h"

#include <QApplication>
#include <QColor>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QImage>
#include <QProcess>
#include <QScreen>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QWidget>
#ifdef FZN_DBUS_ON
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusVariant>
#include <QDBusVirtualObject>
#endif

#include <functional>
#include <memory>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>

static int checks, failures;

#define CHECK(cond, what)                                                                      \
	do {                                                                                   \
		checks++;                                                                      \
		if (!(cond)) {                                                                 \
			failures++;                                                            \
			fprintf(stderr, "  FAIL screen_feed_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                              \
	} while (0)

static bool until(int ms, const std::function<bool()> &done)
{
	QElapsedTimer t;

	t.start();
	while (!done() && t.elapsed() < ms)
		QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
	return done();
}

#ifdef FZN_TEST_X11
/* A WINDOW OF ONE COLOUR with a title. */
static std::unique_ptr<QWidget> coloured(const QString &title, const char *colour, const QRect &at,
                                         Qt::WindowFlags flags = Qt::WindowFlags())
{
	std::unique_ptr<QWidget> w(new QWidget(nullptr, flags));

	w->setWindowTitle(title);
	w->setGeometry(at);
	w->setStyleSheet(QStringLiteral("background: %1;").arg(QLatin1String(colour)));
	w->show();
	(void)until(300, []() { return false; });
	return w;
}

/* TWO WINDOWS OF ONE TITLE, as two terminals have: each entry is the window it
 * was made of, by whatever name it goes meanwhile, and gone with it. */
static void same_title(void)
{
	auto red = coloured("Terminal", "rgb(220, 10, 20)", QRect(20, 20, 300, 200));
	auto green = coloured("Terminal", "rgb(10, 210, 20)", QRect(500, 300, 300, 200));
	QImage last;
	bool stopped = false;
	fzn_screen_feed feed(qApp, [&](const QImage &i) { last = i; }, [&]() { stopped = true; });
	std::vector<fzn_screen_feed::choice> two;

	fzn_test_x11().write(0, "_NET_CLIENT_LIST", XCB_ATOM_WINDOW, { (uint32_t)red->winId(), (uint32_t)green->winId() });
	const bool both = until(10000, [&]() {
		two.clear();
		for (const auto &c : fzn_screen_feed::choices())
			if (c.window)
				two.push_back(c);
		return two.size() == 2u;
	});
	CHECK(both && two[0].words == two[1].words, "fixture: two windows of one title");
	if (!both) {
		fprintf(stderr, "  %d windows are listed\n", (int)two.size());
		return;
	}
	const auto is = [&](size_t i, bool a_red) {
		last = QImage();
		stopped = false;
		if (!feed.start(two[i]))
			return false;
		const bool came = until(10000, [&]() { return stopped || !last.isNull(); }) && !last.isNull();
		const QRgb p = came ? last.pixel(150, 100) : 0;
		feed.stop();
		return came && (a_red ? qRed(p) > 180 && qGreen(p) < 80 : qGreen(p) > 180 && qRed(p) < 80);
	};
	/* AS THE LIST HAS THEM, whichever that is. */
	const bool red_first = is(0, true);
	CHECK(red_first || is(0, false), "the first of two windows of one title is not shown");
	CHECK(is(1, !red_first), "of two windows with one title, another is shown than the one chosen");
	/* ITS TITLE CHANGED while the menu stood: it is still the one. */
	(red_first ? red : green)->setWindowTitle("Terminal: make");
	(void)until(300, []() { return false; });
	CHECK(is(0, red_first), "a window whose title changed since is taken for gone, or for another");
	(red_first ? red : green)->setWindowTitle("Terminal");
	/* AND ONE CLOSED is gone, whoever else has its title. */
	(red_first ? red : green).reset();
	(void)until(300, []() { return false; });
	last = QImage();
	CHECK(!feed.start(two[0]) && feed.why().contains("gone") && !until(1000, [&]() { return !last.isNull(); }),
	      "a window that is gone is shown as another with its title");
	fzn_test_x11().write(0, "_NET_CLIENT_LIST", XCB_ATOM_WINDOW, {});
}

/* A WINDOW NOT WHOLE ON THE SCREEN, which Qt cannot read: partly outside it goes
 * on with what is there and nothing of what lies over it; closed, hidden or
 * wholly outside it ends, said in words of ours. */
static void not_whole(void)
{
	auto paint = coloured("Paint it", "rgb(20, 200, 30)", QRect(100, 100, 600, 400), Qt::FramelessWindowHint);
	QImage last;
	bool stopped = false;
	fzn_screen_feed feed(qApp, [&](const QImage &i) { last = i; }, [&]() { stopped = true; });
	const auto of_two = [&](const std::vector<uint32_t> &listed) {
		fzn_screen_feed::choice it{};

		fzn_test_x11().write(0, "_NET_CLIENT_LIST", XCB_ATOM_WINDOW, listed);
		(void)until(10000, [&]() {
			for (const auto &c : fzn_screen_feed::choices())
				if (c.name == "Paint it")
					it = c;
			return it.window;
		});
		return it;
	};
	const auto shown = [&](const fzn_screen_feed::choice &it) {
		last = QImage();
		stopped = false;
		return feed.start(it) && until(10000, [&]() { return stopped || !last.isNull(); }) && !stopped;
	};
	const auto green = [&](int x, int y) {
		const QRgb p = last.isNull() ? 0 : last.pixel(x, y);
		return qGreen(p) > 180 && qRed(p) < 80;
	};
	const auto one = of_two({ (uint32_t)paint->winId() });

	CHECK(one.window && one.x11 == (unsigned)paint->winId() && shown(one) && green(300, 200), "fixture: a window shown");
	paint->move(-200, 100);
	(void)until(1000, []() { return false; });
	last = QImage();
	CHECK(until(5000, [&]() { return stopped || !last.isNull(); }) && !stopped && last.size() == QSize(600, 400)
	              && green(500, 200) && !green(100, 200),
	      "a window dragged a third off the screen is shown no more");
	{
		auto over = coloured("Private", "rgb(230, 20, 20)", QRect(200, 150, 100, 100), Qt::FramelessWindowHint);
		(void)until(1000, []() { return false; });
		bool seen = false;
		for (int y = 0; y < last.height(); y++)
			for (int x = 0; x < last.width(); x++)
				seen = seen || (qRed(last.pixel(x, y)) > 200 && qGreen(last.pixel(x, y)) < 60);
		CHECK(!last.isNull() && !seen, "what lies over a window partly outside is seen in it");
	}
	paint->move(100, 100);
	(void)until(1000, []() { return false; });
	CHECK(!stopped && green(100, 200) && green(500, 200), "brought back, it is not shown whole");
	paint->move(-900, 100);
	CHECK(until(5000, [&]() { return stopped; }) && feed.why() == "The window is off the screen, and is shown no more.",
	      "a window off the screen did not end it, or it was not said");
	paint->move(100, 100);
	CHECK(shown(one), "fixture: shown again");
	paint->hide();
	CHECK(until(5000, [&]() { return stopped; })
	              && feed.why() == "The window was minimised or is on another desktop, and is shown no more.",
	      "a window hidden did not end it, or it was not said");
	paint->show();
	(void)until(500, []() { return false; });
	/* OF TWO WITH ITS TITLE neither is guessed at: ended instead. */
	auto other = coloured("Paint it", "rgb(20, 20, 220)", QRect(500, 300, 300, 200), Qt::FramelessWindowHint);
	const auto either = of_two({ (uint32_t)paint->winId(), (uint32_t)other->winId() });
	CHECK(either.window && !either.x11, "of two windows with one title, one is taken for the other");
	CHECK(shown(either), "fixture: one of them shown");
	paint->move(-200, 100);
	other->move(-100, 300);
	CHECK(until(5000, [&]() { return stopped; }) && !feed.why().contains("ximage") && feed.why().contains("partly off the screen"),
	      "one of two with a title, partly outside, went on or was not said in our words");
	other.reset();
	paint->move(100, 100);
	const auto last_one = of_two({ (uint32_t)paint->winId() });
	CHECK(last_one.x11 && shown(last_one), "fixture: shown again");
	paint.reset();
	CHECK(until(5000, [&]() { return stopped; }) && feed.why() == "The window was closed, and is shown no more.",
	      "a window closed did not end it, or it was not said");
	fzn_test_x11().write(0, "_NET_CLIENT_LIST", XCB_ATOM_WINDOW, {});
}

/* A SCREEN TAKEN AWAY while it is shown, by RandR's monitors: two halves of the
 * test's display, the right one shown. What is at its place then is another. */
static void taken_away(void)
{
	const QString xrandr = QStandardPaths::findExecutable("xrandr");
	const auto monitor = [&xrandr](const QStringList &what) { return QProcess::execute(xrandr, what) == 0; };
	QImage last;
	bool stopped = false;
	fzn_screen_feed feed(qApp, [&](const QImage &i) { last = i; }, [&]() { stopped = true; });

	if (xrandr.isEmpty()) {
		printf("gui screen_feed_test: no xrandr here: a second screen taken away was NOT tried\n");
		return;
	}
	const auto two = [&]() {
		const bool there = QGuiApplication::screens().size() == 1 && QGuiApplication::screens()[0]->name() == "left";

		return (there || monitor({ "--setmonitor", "left", "640/170x800/210+0+0", "screen" }))
		       && monitor({ "--setmonitor", "right", "640/170x800/210+640+0", "none" })
		       && until(10000, []() { return QGuiApplication::screens().size() == 2; });
	};
	if (!two()) {
		printf("gui screen_feed_test: this display has one monitor, whatever xrandr says: a second taken away was NOT tried\n");
		return;
	}
	/* EACH NOT QUITE ITS SCREEN, or it is a locker. */
	auto plain = coloured("Plain", "rgb(20, 200, 30)", QRect(640, 0, 640, 780), Qt::X11BypassWindowManagerHint);
	auto secret = coloured("Secret", "rgb(230, 20, 20)", QRect(0, 0, 640, 780), Qt::X11BypassWindowManagerHint);
	fzn_screen_feed::choice right{};
	for (const auto &c : fzn_screen_feed::choices())
		if (!c.window && c.at.x() == 640)
			right = c;
	CHECK(!right.name.isEmpty() && feed.start(right) && until(10000, [&]() { return stopped || !last.isNull(); }) && !stopped
	              && last.size() == QSize(640, 800) && qGreen(last.pixel(5, 400)) > 180 && qGreen(last.pixel(635, 400)) > 180,
	      "the second screen is not shown, or not as it is");
	if (failures)
		fprintf(stderr, "  \"%s\" at %d of %d, %dx%d: %s\n", qPrintable(right.name), right.at.x(),
		        (int)QGuiApplication::screens().size(), last.width(), last.height(), qPrintable(feed.why()));
	last = QImage();
	CHECK(monitor({ "--delmonitor", "right" }) && until(10000, [&]() { return stopped; }) && !feed.running()
	              && feed.why().contains("screens of this computer changed"),
	      "the screen shown was taken away, and it is said to be shown");
	bool seen = false;
	(void)until(1000, []() { return false; });
	if (!last.isNull())
		for (int y = 0; y < last.height(); y += 8)
			seen = seen || (qRed(last.pixel(last.width() / 2, y)) > 200 && qGreen(last.pixel(last.width() / 2, y)) < 60);
	CHECK(!seen, "the screen shown was taken away, and the other was seen");
	/* ONE THAT IS LEFT, but is of another size or at another place. */
	CHECK(two(), "fixture: two screens again");
	(void)until(1000, []() { return false; });
	stopped = false;
	fzn_screen_feed::choice left{};
	for (const auto &c : fzn_screen_feed::choices())
		if (!c.window && c.at.x() == 0)
			left = c;
	CHECK(feed.start(left) && !until(1500, [&]() { return stopped; }), "fixture: the first screen shown");
	CHECK(monitor({ "--delmonitor", "right" }) && until(10000, [&]() { return stopped; }), "a screen gone, another is still shown");
	(void)monitor({ "--delmonitor", "left" });
}

/* A LOCK THAT TELLS NOBODY is a window over all the others that no window
 * manager has: that ends it. What a person sees at full size does not. */
static void covered(void)
{
	bool stopped = false;
	fzn_screen_feed feed(qApp, nullptr, [&]() { stopped = true; });
	const QRect all = QGuiApplication::primaryScreen()->geometry();
	const auto stands = [&]() { return !until(2500, [&]() { return stopped; }) && feed.running(); };

	CHECK(feed.start(fzn_screen_feed::choices()[0]), "fixture: the screen shown");
	{
		auto film = coloured("A film", "black", all, Qt::X11BypassWindowManagerHint);
		fzn_test_x11().write(film->winId(), "WM_STATE", 0, { 1u, 0u });
		CHECK(stands(), "a window at full size, as a film is seen, ended it");
	}
	{
		auto told = coloured("A word", "yellow", QRect(400, 0, 300, 40), Qt::X11BypassWindowManagerHint);
		CHECK(stands(), "a small window above the others ended it");
		auto lock = coloured("", "black", all, Qt::X11BypassWindowManagerHint);
		told->raise();
		CHECK(until(4000, [&]() { return stopped; }) && !feed.running() && feed.why().contains("lock"),
		      "a locker that tells nobody covers the screen, and the screen is still shown");
	}
	/* WITH A WINDOW MANAGER THAT DRAWS EACH WINDOW APART, whose own window over
	 * all of it is no lock; and no window has a hole then. */
	CHECK(fzn_screen_feed::holes(), "where windows are drawn on one screen, none is said to have holes");
	const QString xfwm = QStandardPaths::findExecutable("xfwm4");
	if (xfwm.isEmpty()) {
		printf("gui screen_feed_test: no xfwm4 here: a compositing window manager was NOT tried\n");
		return;
	}
	QProcess wm;
	fzn_bounded(wm);
	wm.start(xfwm, { "--compositor=on" });
	CHECK(wm.waitForStarted(5000) && until(15000, []() { return !fzn_screen_feed::holes(); }),
	      "windows drawn apart are said to have holes");
	stopped = false;
	auto work = coloured("Work", "white", QRect(100, 100, 400, 300));
	CHECK(feed.start(fzn_screen_feed::choices()[0]) && stands(), "a compositor's own window ended it");
	work->showFullScreen();
	CHECK(stands(), "a window made full-screen by the window manager ended it");
	auto lock = coloured("", "black", all, Qt::X11BypassWindowManagerHint);
	CHECK(until(4000, [&]() { return stopped; }), "a locker over a window manager's windows is not seen");
	wm.kill();
	wm.waitForFinished(5000);
}
#endif

/* ON THE TEST'S OWN DISPLAY. */
static int capture(void)
{
	QWidget green;
	int got = 0;
	QImage last;
	bool stopped = false;
	fzn_screen_feed feed(
	        qApp,
	        [&](const QImage &i) {
		        got++;
		        last = i;
	        },
	        [&]() { stopped = true; });

	CHECK(QGuiApplication::platformName() == "xcb", "fixture: not on X11");
	green.setGeometry(100, 100, 300, 200);
	green.setStyleSheet("background: rgb(10, 200, 30);");
	green.show();
	CHECK(fzn_screen_feed::offered(), "an X11 screen is not offered");
	const auto choices = fzn_screen_feed::choices();
	CHECK(choices.size() >= 1u && !choices[0].window && choices[0].words == "The whole screen (1280 x 800)",
	      "the screen is not among what can be shown, with its size");
	CHECK(!got, "a picture came before anything was chosen");
	CHECK(!choices.empty() && feed.start(choices[0]) && feed.running(), "the screen could not be shown");
	/* A SCREEN THAT STANDS STILL gives its picture too. */
	const bool came = until(20000, [&]() { return stopped || (!last.isNull() && qGreen(last.pixel(250, 200)) > 180); });
	CHECK(came && last.size() == QSize(1280, 800), "no picture of the screen came, as large as it is");
	if (!came)
		fprintf(stderr, "  %d pictures, stopped %d: %s\n", got, stopped, qPrintable(feed.why()));
	feed.stop();
	got = 0;
	green.setStyleSheet("background: rgb(200, 10, 30);");
	(void)until(1000, []() { return false; });
	CHECK(!got && !feed.running() && !stopped, "stopped, pictures still come, or it was said to end by itself");
	fzn_screen_feed::choice gone = choices[0];
	gone.name = "none of that name";
	CHECK(!feed.start(gone) && !feed.why().isEmpty() && !feed.running(), "a screen that is gone is shown as another");
#ifdef FZN_TEST_X11
	green.hide();
	same_title();
	not_whole();
	covered();
#else
	printf("gui screen_feed_test: no xcb here: two windows of one title, and a lock that tells nobody, were NOT tried\n");
#endif
	printf("gui screen_feed_test: %d checks on a display of its own, %d failed\n", checks, failures);
	return failures != 0;
}

#ifdef FZN_DBUS_ON
/* THE TEST AS logind, for its own session's two words. */
class sessions : public QDBusVirtualObject {
public:
	bool active = true, locked = false;
	int asked = 0;
	QString introspect(const QString &) const override { return QString(); }
	bool handleMessage(const QDBusMessage &m, const QDBusConnection &c) override
	{
		const QString what = m.arguments().value(1).toString();

		if (m.member() != QLatin1String("Get") || m.arguments().value(0).toString() != "org.freedesktop.login1.Session")
			return false;
		asked += what == "Active";
		return c.send(m.createReply(QVariant::fromValue(QDBusVariant(what == "Active" ? active : locked))));
	}
};

/* THE TEST AS THE SCREEN SAVER. */
class saver : public QDBusVirtualObject {
public:
	bool on = false;
	int asked = 0;
	QString introspect(const QString &) const override { return QString(); }
	bool handleMessage(const QDBusMessage &m, const QDBusConnection &c) override
	{
		if (m.member() != QLatin1String("GetActive"))
			return false;
		asked++;
		return c.send(m.createReply(on));
	}
};
#endif

int main(int argc, char **argv)
{
	if (argc > 1 && !strcmp(argv[1], "--capture")) {
		QApplication app(argc, argv);
		return capture();
	}
#ifdef FZN_TEST_X11
	if (argc > 1 && !strcmp(argv[1], "--monitors")) {
		QApplication app(argc, argv);
		taken_away();
		printf("gui screen_feed_test: %d checks of a screen taken away, %d failed\n", checks, failures);
		return failures != 0;
	}
#endif
	qputenv("QT_QPA_PLATFORM", "offscreen");
	/* THIS MACHINE'S OWN LOCK is nobody's here. */
	qputenv("DBUS_SYSTEM_BUS_ADDRESS", "disabled:");
	qunsetenv("TDE_FULL_SESSION");
	qunsetenv("XDG_CURRENT_DESKTOP");

	/* THE BUS FIRST, as Qt reads where it is once. */
	QProcess bus;
	fzn_bounded(bus);
	QByteArray address;
	const QString daemon = QStandardPaths::findExecutable("dbus-daemon");
	if (!daemon.isEmpty()) {
		bus.start(daemon, { "--session", "--nofork", "--print-address" });
		if (bus.waitForStarted(5000) && bus.waitForReadyRead(5000))
			address = bus.readLine().trimmed();
	}
	qputenv("DBUS_SESSION_BUS_ADDRESS", address.isEmpty() ? QByteArray("disabled:") : address);
	/* THE SYSTEM'S BUS IS THAT ONE TOO, with a logind of the test's own. */
	qputenv("DBUS_SYSTEM_BUS_ADDRESS", address.isEmpty() ? QByteArray("disabled:") : address);
	QApplication app(argc, argv);

	{
		fzn_screen_feed feed(&app, nullptr, nullptr);

		CHECK(!fzn_screen_feed::offered() && fzn_screen_feed::choices().empty(), "a screen is offered where there is none");
		CHECK(!feed.start({}) && !feed.why().isEmpty() && !feed.running(), "one started where there is none, or did not say why not");
	}

#ifdef FZN_DBUS_ON
	if (address.isEmpty()) {
		printf("gui screen_feed_test: no dbus-daemon here: the lock was NOT asked for over D-Bus\n");
	} else {
		QDBusConnection mine = QDBusConnection::connectToBus(QString::fromLatin1(address), "saver");
		saver s;
		bool stopped = false;
		fzn_screen_feed feed(&app, nullptr, [&]() { stopped = true; });

		fzn_screen_feed::set_test_choices({ { "one", false, 0, "one", QRect() } });
		CHECK(mine.registerVirtualObject("/org/freedesktop/ScreenSaver", &s)
		              && mine.registerService("org.freedesktop.ScreenSaver"),
		      "fixture: a screen saver on the bus");
		CHECK(feed.start(fzn_screen_feed::choices()[0]), "fixture: a screen shown");
		CHECK(until(5000, [&]() { return s.asked >= 2; }) && !stopped && feed.running(),
		      "the screen saver is not asked each second, or it ended with the screen not locked");
		s.on = true;
		CHECK(until(5000, [&]() { return stopped; }) && !feed.running() && feed.why().contains("locked"),
		      "the screen locked, it is still shown");
		/* AN ANSWER LATE, to a showing that ended, ends no other. */
		s.on = false;
		/* AND logind: another session that has the screen, where this one had
		 * it; not one it never called active. */
		sessions l;
		CHECK(mine.registerVirtualObject("/org/freedesktop/login1/session/auto", &l)
		              && mine.registerService("org.freedesktop.login1"),
		      "fixture: a logind on the bus");
		stopped = false;
		CHECK(feed.start(fzn_screen_feed::choices()[0]) && until(6000, [&]() { return l.asked >= 2; }) && !stopped,
		      "a session that has the screen is not asked each second, or ended it");
		l.active = false;
		CHECK(until(5000, [&]() { return stopped; }) && !feed.running() && feed.why().contains("Another session"),
		      "another session has the screen, and it is still shown");
		stopped = false;
		CHECK(feed.start(fzn_screen_feed::choices()[0]) && !until(3500, [&]() { return stopped; }),
		      "a session that logind never called active cannot show its screen");
		l.locked = true;
		CHECK(until(5000, [&]() { return stopped; }) && feed.why().contains("locked"), "locked as logind says, it is still shown");
		l.locked = false;
		l.active = true;
		stopped = false;
		CHECK(feed.start(fzn_screen_feed::choices()[0]), "fixture: shown again");
		CHECK(until(2500, [&]() { return stopped; }) == false && feed.running(), "unlocked again, it cannot be shown");
		feed.stop();
		fzn_screen_feed::set_test_choices({});
	}
#endif

	/* TRINITY'S LOCK, asked by its own command, which is a script here: `says` is
	 * its answer, and each asking a line in `asked`. */
	{
		QTemporaryDir dir;
		const auto file = [&dir](const char *name, const QByteArray &what) {
			QFile f(dir.filePath(QLatin1String(name)));

			return f.open(QIODevice::WriteOnly) && f.write(what) == what.size();
		};
		const auto times = [&dir]() {
			QFile f(dir.filePath("asked"));

			return f.open(QIODevice::ReadOnly) ? (int)f.readAll().count('\n') : 0;
		};
		const QByteArray path = qgetenv("PATH");
		bool stopped = false;
		fzn_screen_feed feed(&app, nullptr, [&]() { stopped = true; });

		CHECK(file("dcop", "#!/bin/sh\nd=${0%/*}\necho \"$*\" >>$d/asked\n. $d/says\n") && file("says", "echo false")
		              && QFile::setPermissions(dir.filePath("dcop"), QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner),
		      "fixture: a dcop of the test's own");
		qputenv("PATH", dir.path().toLocal8Bit() + ':' + path);
		fzn_screen_feed::set_test_choices({ { "one", false, 0, "one", QRect() } });
		CHECK(feed.start(fzn_screen_feed::choices()[0]), "fixture: a screen shown");
		(void)until(1500, []() { return false; });
		CHECK(!times(), "Trinity is asked where it does not run");
		qputenv("TDE_FULL_SESSION", "true");
		CHECK(until(8000, [&]() { return times() >= 2; }) && !stopped && feed.running(),
		      "Trinity is not asked each second, or it ended with the screen not locked");
		QFile asked(dir.filePath("asked"));
		CHECK(asked.open(QIODevice::ReadOnly) && asked.readLine() == "kdesktop KScreensaverIface isBlanked\n",
		      "Trinity was asked something else");
		CHECK(file("says", "echo true") && until(5000, [&]() { return stopped; }) && !feed.running()
		              && feed.why().contains("locked"),
		      "Trinity locked the screen, and it is still shown");
		/* ONE THAT NEVER ANSWERS is not asked by another beside it, and is
		 * let go of. */
		stopped = false;
		CHECK(file("says", "exec sleep 60") && feed.start(fzn_screen_feed::choices()[0]), "fixture: shown again");
		const int before = times();
		(void)until(2500, []() { return false; });
		CHECK(times() - before == 1 && feed.running(), "a Trinity that does not answer is asked by one more each second");
		CHECK(until(8000, [&]() { return times() - before >= 2; }), "one that did not answer is waited for for ever");
		feed.stop();
		fzn_screen_feed::set_test_choices({});
		qunsetenv("TDE_FULL_SESSION");
		qputenv("PATH", path);
	}

	const int came = fzn_on_own_display({ "--capture" }, "1280x800x24", 150000);
	if (came == FZN_NO_XVFB)
		printf("gui screen_feed_test: no Xvfb here: a real capture was NOT tried\n");
	else
		CHECK(came == 0, "a real capture did not pass");
#ifdef FZN_TEST_X11
	/* APART, as the display is another afterwards. */
	if (came != FZN_NO_XVFB)
		CHECK(fzn_on_own_display({ "--monitors" }, "1280x800x24", 120000) == 0, "a screen taken away did not pass");
#endif
	bus.terminate();
	bus.waitForFinished(5000);

	if (failures) {
		fprintf(stderr, "gui screen_feed_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui screen_feed_test: all %d checks passed\n", checks);
	return 0;
}
