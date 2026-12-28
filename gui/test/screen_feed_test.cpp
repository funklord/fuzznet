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
#include <QImage>
#include <QProcess>
#include <QStandardPaths>
#include <QWidget>
#ifdef FZN_DBUS_ON
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusVirtualObject>
#endif

#include <functional>
#include <signal.h>
#include <stdio.h>
#include <string.h>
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
		env.remove("WAYLAND_DISPLAY");
		env.remove("XAUTHORITY");
		self.setProcessEnvironment(env);
		self.setProcessChannelMode(QProcess::ForwardedChannels);
		/* NEVER WITHOUT ONE: what is left is the desktop's. */
		if (!number.isEmpty())
			self.start(QCoreApplication::applicationFilePath(), { "--capture" });
		if (!self.waitForFinished(90000))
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
