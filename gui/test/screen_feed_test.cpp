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

#include <QApplication>
#include <QColor>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QImage>
#include <QLibrary>
#include <QProcess>
#include <QScreen>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QWidget>
#ifdef FZN_DBUS_ON
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusVirtualObject>
#endif

#if defined(FZN_XCB_ON) && QT_VERSION >= QT_VERSION_CHECK(6, 2, 0)
#include <QtGui/qguiapplication_platform.h>
#include <xcb/xcb.h>
#endif

#include <functional>
#include <memory>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>
#ifdef __linux__
#include <sys/prctl.h>
#endif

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

/* A PROGRAM THAT GOES when this test does, however it ends. */
static void bounded(QProcess &p)
{
#ifdef __linux__
	p.setChildProcessModifier([]() { (void)prctl(PR_SET_PDEATHSIG, SIGKILL); });
#endif
	p.setProcessChannelMode(QProcess::SeparateChannels);
}

#if defined(FZN_XCB_ON) && QT_VERSION >= QT_VERSION_CHECK(6, 2, 0)
/* WHAT A WINDOW MANAGER WRITES, by the connection Qt has: 32-bit words in
 * `name` of `window`, 0 the root. */
static void write_property(WId window, const char *name, xcb_atom_t type, const std::vector<uint32_t> &words)
{
	QLibrary x(QStringLiteral("xcb"), 1);
	xcb_connection_t *c = qApp->nativeInterface<QNativeInterface::QX11Application>()->connection();
	const auto intern = reinterpret_cast<decltype(&xcb_intern_atom)>(x.resolve("xcb_intern_atom"));
	const auto interned = reinterpret_cast<decltype(&xcb_intern_atom_reply)>(x.resolve("xcb_intern_atom_reply"));
	const auto change = reinterpret_cast<decltype(&xcb_change_property)>(x.resolve("xcb_change_property"));
	const auto flush = reinterpret_cast<decltype(&xcb_flush)>(x.resolve("xcb_flush"));
	const auto setup = reinterpret_cast<decltype(&xcb_get_setup)>(x.resolve("xcb_get_setup"));
	const auto roots = reinterpret_cast<decltype(&xcb_setup_roots_iterator)>(x.resolve("xcb_setup_roots_iterator"));
	xcb_intern_atom_reply_t *a = interned(c, intern(c, 0, (uint16_t)strlen(name), name), nullptr);

	if (a)
		(void)change(c, XCB_PROP_MODE_REPLACE, window ? (xcb_window_t)window : roots(setup(c)).data->root, a->atom,
		             type ? type : a->atom, 32, (uint32_t)words.size(), words.data());
	free(a);
	(void)flush(c);
}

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

	write_property(0, "_NET_CLIENT_LIST", XCB_ATOM_WINDOW, { (uint32_t)red->winId(), (uint32_t)green->winId() });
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
	write_property(0, "_NET_CLIENT_LIST", XCB_ATOM_WINDOW, {});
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
		write_property(film->winId(), "WM_STATE", 0, { 1u, 0u });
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
	bounded(wm);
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
#if defined(FZN_XCB_ON) && QT_VERSION >= QT_VERSION_CHECK(6, 2, 0)
	green.hide();
	same_title();
	covered();
#else
	printf("gui screen_feed_test: no xcb here: two windows of one title, and a lock that tells nobody, were NOT tried\n");
#endif
	printf("gui screen_feed_test: %d checks on a display of its own, %d failed\n", checks, failures);
	return failures != 0;
}

#ifdef FZN_DBUS_ON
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
	qputenv("QT_QPA_PLATFORM", "offscreen");
	/* THIS MACHINE'S OWN LOCK is nobody's here. */
	qputenv("DBUS_SYSTEM_BUS_ADDRESS", "disabled:");
	qunsetenv("TDE_FULL_SESSION");
	qunsetenv("XDG_CURRENT_DESKTOP");

	/* THE BUS FIRST, as Qt reads where it is once. */
	QProcess bus;
	bounded(bus);
	QByteArray address;
	const QString daemon = QStandardPaths::findExecutable("dbus-daemon");
	if (!daemon.isEmpty()) {
		bus.start(daemon, { "--session", "--nofork", "--print-address" });
		if (bus.waitForStarted(5000) && bus.waitForReadyRead(5000))
			address = bus.readLine().trimmed();
	}
	qputenv("DBUS_SESSION_BUS_ADDRESS", address.isEmpty() ? QByteArray("disabled:") : address);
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

	const QString xvfb = QStandardPaths::findExecutable("Xvfb");
	if (xvfb.isEmpty()) {
		printf("gui screen_feed_test: no Xvfb here: a real capture was NOT tried\n");
	} else {
		QProcess x, self;

		bounded(x);
		bounded(self);
		x.start("/bin/sh", { "-c", "exec \"$0\" -displayfd 1 -screen 0 1280x800x24 -nolisten tcp 2>/dev/null", xvfb });
		QByteArray number;
		while (!number.contains('\n') && x.waitForReadyRead(20000))
			number += x.readAll();
		number = number.trimmed();
		CHECK(!number.isEmpty(), "fixture: Xvfb gave no display");
		QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
		env.insert("DISPLAY", ":" + QString::fromLatin1(number));
		env.insert("QT_QPA_PLATFORM", "xcb");
		/* BY WHICH Qt knows that windows can be captured. */
		env.insert("XDG_SESSION_TYPE", "x11");
		env.remove("WAYLAND_DISPLAY");
		env.remove("XAUTHORITY");
		/* AND WHAT A WINDOW MANAGER WRITES of its own goes with the test. */
		QTemporaryDir home;
		env.insert("HOME", home.path());
		env.insert("XDG_CONFIG_HOME", home.path());
		env.insert("XDG_CACHE_HOME", home.path());
		self.setProcessEnvironment(env);
		self.setProcessChannelMode(QProcess::ForwardedChannels);
		/* NEVER WITHOUT ONE: what is left is the desktop's. */
		if (!number.isEmpty())
			self.start(QCoreApplication::applicationFilePath(), { "--capture" });
		if (!self.waitForFinished(150000))
			self.kill();
		self.waitForFinished(5000);
		CHECK(self.exitStatus() == QProcess::NormalExit && self.exitCode() == 0, "a real capture did not pass");
		x.terminate();
		if (!x.waitForFinished(5000))
			x.kill();
		x.waitForFinished(5000);
	}
	bus.terminate();
	bus.waitForFinished(5000);

	if (failures) {
		fprintf(stderr, "gui screen_feed_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui screen_feed_test: all %d checks passed\n", checks);
	return 0;
}
