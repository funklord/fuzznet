/*
 * call_screen_test -- a screen shown in a call, fuzznet sec 2182: ada's bar
 * and bob's, each with a scripted node, their channels joined by a line of the
 * test's that can lose frames and keeps count of what went.
 *
 * NOTHING OF THE SCREEN GOES before ada chose one, nor after she stopped --
 * by the button, by the strip or closing it, by the camera, the lock, the
 * phone's own call, another call answered, the channel gone, the call over.
 * What bob sees is what ada's screen is, each pixel, also over a line that
 * loses a fifth; a program from before is shown a small picture often enough
 * to leave standing. While it is shown a red line says so and to whom. And
 * bob looks closer, about the place he points at.
 */
#include "../call_audio.h"
#include "../call_bar.h"
#include "../call_screen.h"
#include "../call_video.h"
#include "../menu_exec.h"
#include "../screen_view.h"
#include "own_display.h"
#include "packed_picture.h"

#include <QApplication>
#include <QBuffer>
#include <QColorSpace>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QImage>
#include <QLabel>
#include <QMouseEvent>
#include <QPainter>
#include <QPushButton>
#include <QScreen>
#include <QSocketNotifier>
#include <QTimer>
#include <QWheelEvent>

#include <functional>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int checks, failures;

#define CHECK(cond, what)                                                                      \
	do {                                                                                   \
		checks++;                                                                      \
		if (!(cond)) {                                                                 \
			failures++;                                                            \
			fprintf(stderr, "  FAIL call_screen_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                              \
	} while (0)

#define BOB "b0b0000000000000000000000000000000000000000000000000000000000001"
#define CLEO "c1e0000000000000000000000000000000000000000000000000000000000001"
#define CALL "1111222233334444"
#define SECOND "5555666677778888"
#define NOW 1700000000u

/* A NODE with what it lists as live. */
struct scripted {
	char live[256];
};

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	struct scripted *n = static_cast<struct scripted *>(ctx);

	if (!strcmp(line, "list call"))
		return (size_t)snprintf(reply, cap, "ok %s\n", n->live);
	if (!strcmp(line, "list contact 0"))
		return (size_t)snprintf(reply, cap, "ok 2 0 bob," BOB " cleo," CLEO "\n");
	if (!strncmp(line, "get call ", 9))
		return (size_t)snprintf(reply, cap, strstr(n->live, line + 9) ? "ok live\n" : "ok ended hung-up\n");
	if (!strncmp(line, "set call ", 9))
		return (size_t)snprintf(reply, cap, "ok\n");
	if (!strncmp(line, "add frame ", 10))
		return (size_t)snprintf(reply, cap, "ok sent\n");
	if (!strncmp(line, "list frame ", 11))
		return (size_t)snprintf(reply, cap, "ok 0 0\n");
	return (size_t)snprintf(reply, cap, "error no such thing\n");
}

/* ONE MESSAGE off a channel, not waited for: its length, 0 for none. */
static size_t one_message(int fd, uint8_t *out, size_t cap)
{
	size_t len, got = 0;

	if (recv(fd, out, 2, MSG_DONTWAIT) != 2)
		return 0;
	len = (size_t)out[0] << 8 | out[1];
	if (len + 2u > cap)
		return 0;
	while (got < len) {
		const ssize_t n = read(fd, out + 2 + got, len - got);

		if (n <= 0)
			return 0;
		got += (size_t)n;
	}
	return len + 2u;
}

/* THE LINE between the two: the node's ends of ada's channel and bob's. */
struct line {
	int ada = -1, bob = -1;
	unsigned loss = 0;       /* in a hundred, either way */
	bool bob_answers = true; /* false: a program from before, which says nothing on stream 3 */
	int tiles = 0, others = 0, small = 0, over = 0, larger = 0;
	qint64 small_apart = 0;
	QElapsedTimer since_small;

	void forget() { tiles = others = small = over = larger = 0, small_apart = 0, since_small.invalidate(); }
	void carry()
	{
		static uint8_t wire[2 + 8192 + 64];
		size_t n;

		while (ada >= 0 && (n = one_message(ada, wire, sizeof(wire))) != 0u) {
			/* 2 of length, 10 of head, STREAM, FROM, SEQ, AT: the media at 23. */
			if (n <= 23u || wire[3] != 129)
				continue;
			if (wire[12] == 3)
				wire[23] == 2 ? tiles++ : wire[23] == 4 ? over++ : others++;
			if (wire[12] == 2) {
				const QImage p = QImage::fromData(wire + 23, (int)(n - 23u), "JPG");

				small++;
				larger += p.isNull() || p.width() > 320 || p.height() > 240;
				if (since_small.isValid())
					small_apart = qMax(small_apart, since_small.elapsed());
				since_small.start();
			}
			if (bob >= 0 && (unsigned)(rand() % 100) >= loss)
				(void)!write(bob, wire, n);
		}
		while (bob >= 0 && (n = one_message(bob, wire, sizeof(wire))) != 0u)
			if (n > 23u && wire[3] == 129 && bob_answers && ada >= 0 && (unsigned)(rand() % 100) >= loss)
				(void)!write(ada, wire, n);
	}
	/* `ms` of it, or until `done`. */
	bool run(int ms, const std::function<bool()> &done = nullptr)
	{
		QElapsedTimer t;

		t.start();
		while (t.elapsed() < ms) {
			QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
			carry();
			if (done && done())
				return true;
			usleep(2000);
		}
		return !done;
	}
};

/* A CHANNEL for `bar`'s call, the node's end returned. */
static int channel(fzn_call_bar &bar, const char *id)
{
	static const uint8_t ok_status[] = { 0, 3, 19, 0, 0 };
	int sv[2];

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0
	    || write(sv[1], ok_status, sizeof(ok_status)) != (ssize_t)sizeof(ok_status)
	    || !bar.video()->attach(sv[0], QString::fromLatin1(id)))
		return -1;
	return sv[1];
}

/* A SCREEN: windows, small letters, and a photograph's noise in a corner of it
 * where asked; `mark` moves something. */
static QImage a_screen(int w, int h, int mark, bool photo = false)
{
	QImage s(w, h, QImage::Format_RGB32);
	s.fill(QColor(58, 110, 165));
	QPainter p(&s);

	p.fillRect(60, 40, w - 200, h - 120, Qt::white);
	p.setPen(Qt::black);
	for (int y = 60; y < h - 100; y += 14)
		p.drawText(70, y, QStringLiteral("The quick brown fox jumps over the lazy dog, line %1 of %2").arg(y).arg(mark));
	p.end();
	if (photo)
		for (int y = 0; y < 128; y++)
			for (int x = 0; x < 256; x++)
				s.setPixel(x, y, qRgb(rand() & 255, rand() & 255, rand() & 255));
	return s;
}

/* A BAR with no call yet: one that found a call as it was made would have
 * opened this machine's own sound before the test's is given it. */
static fzn_call_bar *made(struct scripted *n)
{
	snprintf(n->live, sizeof n->live, "0");
	fzn_call_bar *b = new fzn_call_bar(node, n, QStringLiteral("/nonexistent"));

	b->audio()->set_test_io([](int16_t *, size_t) { return (size_t)0; }, [](const int16_t *, size_t) {});
	b->set_now(NOW);
	b->resize(1000, 700);
	return b;
}

#ifdef FZN_TEST_X11
/* ANOTHER PROGRAM on the strip's display, told on its standard input what its
 * window is to be: a letter a time, answered with whether it has the keyboard. */
static int front(void)
{
	QWidget work, film(nullptr, Qt::X11BypassWindowManagerHint);
	QSocketNotifier in(0, QSocketNotifier::Read);

	work.setWindowTitle("Another program");
	work.setStyleSheet("background: rgb(20, 60, 200);");
	film.setStyleSheet("background: black;");
	work.setGeometry(0, 0, 1000, 700);
	/* NOT QUITE THE SCREEN: one that is, the feed takes for a locker and ends
	 * the showing (screen_feed_test's `covered`), and Xfce's compositor draws
	 * nothing over it at all. */
	film.setGeometry(QGuiApplication::primaryScreen()->geometry().adjusted(0, 0, -40, 0));
	QObject::connect(&in, &QSocketNotifier::activated, [&]() {
		char what = 0;

		if (read(0, &what, 1) != 1 || what == 'q') {
			QCoreApplication::quit();
			return;
		}
		if (what == 'w')
			work.showNormal();
		if (what == 'f')
			work.showFullScreen();
		if (what == 'w' || what == 'f') {
			work.raise();
			work.activateWindow();
		}
		if (what == 'u')
			film.show();
		if (what == 'd')
			film.hide();
		(void)!write(1, work.isActiveWindow() ? "1" : "0", 1);
	});
	return QCoreApplication::exec();
}

/* THE STRIP AS THE DISPLAY HAS IT, sec 2182, under a window manager: its red is
 * looked for in the server's own picture of the whole screen, whatever is in
 * front. What its flags are says nothing of that: a tool window was hidden by
 * twin as soon as another program was used. */
static int strip(const QString &which)
{
	struct scripted at_ada;
	struct line l;
	QProcess wm, another, other;
	const fzn_test_x11 x;
	const QByteArray name = which.toLocal8Bit();
	const auto wait = [&l](int ms, const std::function<bool()> &done) { return l.run(ms, done); };

	fzn_call_audio::set_test_no_devices();
	fzn_screen_feed::set_test_locked([]() { return false; });
	fzn_bounded(wm);
	fzn_bounded(another);
	fzn_bounded(other);
	/* EACH STARTS MORE, which outlive it -- a bus and what is on it, Trinity's
	 * five: all in a process namespace that goes with it, their sockets in a
	 * /tmp/.ICE-unix of their own. */
	const bool apart = QProcess::execute("unshare", { "--user", "--map-root-user", "--mount", "--pid", "--fork", "true" }) == 0;
	const QStringList run = QStringList({ "dbus-run-session", "--" }) + which.split(' ');
	const auto begin = [apart, &run](QProcess &as, const QStringList &more) {
		if (apart)
			as.start("unshare",
			         QStringList({ "--user", "--map-root-user", "--mount", "--pid", "--fork", "--kill-child=KILL", "sh", "-c",
			                       "mkdir -p /tmp/.ICE-unix; mount -t tmpfs none /tmp/.ICE-unix; exec \"$@\"", "sh" })
			                 + run + more);
		else
			as.start(run[0], run.mid(1) + more);
	};
	if (apart || !which.endsWith("twin")) {
		begin(wm, {});
	} else {
		printf("gui call_screen_test: no namespace for %s here: the strip was NOT tried under it\n", name.constData());
		return 0;
	}
	/* ITS NAME COMES FIRST, and the desktop only once it has the windows: ten
	 * seconds later of twin. */
	CHECK(wait(60000, [&]() { return x.read("_NET_CURRENT_DESKTOP", ~0u) != ~0u; }), "fixture: no window manager started");
	if (failures) {
		fprintf(stderr, "  %s: %s\n", name.constData(), wm.readAllStandardError().constData());
		return 1;
	}
	x.ask("_NET_NUMBER_OF_DESKTOPS", 4);

	fzn_call_bar *ada = made(&at_ada);
	snprintf(at_ada.live, sizeof at_ada.live, "1 " CALL ",up,1," BOB);
	l.ada = channel(*ada, CALL);
	const QScreen *screen = QGuiApplication::primaryScreen();
	fzn_screen_feed::set_test_choices({ { "The whole screen", false, 0, screen->name(), screen->geometry() } });
	ada->resize(700, 400);
	ada->show();
	ada->refresh();
	/* A FIXTURE'S WAIT, as long as the manager's own above: on a loaded machine
	 * the keyboard asked for before the manager was ready is asked for again. */
	const auto bar_there = [&]() {
		const QImage all = QGuiApplication::primaryScreen()->grabWindow(0).toImage();
		if (!ada->isActiveWindow())
			ada->activateWindow();
		return ada->isActiveWindow() && qGray(all.pixel(ada->geometry().center())) > 40;
	};
	CHECK(wait(60000, bar_there), "fixture: the bar is not on the screen");
	other.start(QCoreApplication::applicationFilePath(), { "--front" });
	CHECK(other.waitForStarted(5000) && ada->show_screen(fzn_screen_feed::choices()[0]), "fixture: a screen shown");

	const char *dir = getenv("FZN_SHOT_DIR");
	int shot = 0;
	const auto red = [&]() {
		const QRect at = ada->screen_strip() ? ada->screen_strip()->geometry() : QRect();
		const QImage all = QGuiApplication::primaryScreen()->grabWindow(0).toImage();
		int n = 0;

		for (int py = at.top(); py <= at.bottom() && at.isValid(); py++)
			for (int px = at.left(); px <= at.right(); px++) {
				const QRgb p = all.pixel(px, py);
				n += qRed(p) == 0xb3 && qGreen(p) == 0x26 && qBlue(p) == 0x1e;
			}
		return n > at.width() * at.height() / 3;
	};
	/* SEEN, and still so two seconds on. */
	const auto seen = [&](const char *what) {
		const bool came = wait(4000, red) && (wait(2000, nullptr), red());

		if (dir && *dir)
			(void)QGuiApplication::primaryScreen()->grabWindow(0).save(
			        QStringLiteral("%1/strip_%2_%3.png").arg(QString::fromUtf8(dir), QString(which).replace('/', '_')).arg(shot++));
		if (!came)
			fprintf(stderr, "  under %s: %s\n", name.constData(), what);
		return came;
	};
	/* TOLD, AND DONE: its last answer. */
	const auto tell = [&](char what) {
		(void)other.write(&what, 1);
		(void)wait(3000, [&]() { return other.bytesAvailable() > 0; });
		(void)wait(700, nullptr);
		return other.readAll().endsWith('1');
	};
	CHECK(seen("nothing in front"), "the strip is not on the screen");
	(void)tell('w');
	CHECK(tell('?'), "fixture: another program in front, with the keyboard");
	CHECK(seen("another program in front"), "another program in front, the strip is gone and the screen still shown");
	CHECK(tell('?'), "the strip takes the keyboard from the program that is used");
	ada->showMinimized();
	CHECK(seen("the bar minimised"), "the bar minimised, the strip is gone with it");
	(void)tell('f');
	CHECK(seen("a full-screen window"), "under a full-screen window the strip is not seen");
	(void)tell('w');
	(void)tell('u');
	CHECK(seen("an unmanaged window over it"), "a window that no manager has covers the strip for good");
	(void)tell('d');
	x.ask("_NET_CURRENT_DESKTOP", 2);
	CHECK(wait(5000, [&]() { return x.read("_NET_CURRENT_DESKTOP", 0) == 2u; }), "fixture: another virtual desktop");
	CHECK(seen("another virtual desktop"), "on another virtual desktop the screen is shown and no strip says so");
	x.ask("_NET_CURRENT_DESKTOP", 0);
	/* STARTED AGAIN, as a person does whose desktop hangs, sec 2196: xfwm4
	 * draws no unmanaged window that was there before it. */
	const unsigned first = x.read("_NET_SUPPORTING_WM_CHECK", 0);
	begin(another, { "--replace" });
	CHECK(first && wait(60000, [&]() {
		const unsigned is = x.read("_NET_SUPPORTING_WM_CHECK", 0);
		return is && is != first;
	}), "fixture: the window manager was not started again");
	(void)wait(3000, nullptr);
	(void)tell('f');
	CHECK(seen("a window manager started again"), "the window manager started again, the strip is gone and the screen still shown");
	(void)tell('w');
	/* AND ONE THAT DIED, another in its place. */
	for (QProcess *one : { &wm, &another }) {
		one->kill();
		one->waitForFinished(5000);
	}
	begin(wm, {});
	CHECK(wait(60000, [&]() { return wm.state() == QProcess::Running && fzn_screen_feed::manager() != 0; }),
	      "fixture: no window manager after the last");
	(void)wait(3000, nullptr);
	(void)tell('f');
	CHECK(seen("a window manager after one that died"), "the window manager killed and another started, the strip is gone");
	(void)tell('w');
	/* THE KEYBOARD STILL STOPS IT: the bar brought back has its button. */
	ada->showNormal();
	ada->activateWindow();
	QPushButton *stop = nullptr;
	for (QPushButton *b : ada->findChildren<QPushButton *>())
		if (b->isVisible() && b->text() == "Stop showing")
			stop = b;
	CHECK(wait(5000, [&]() { return ada->isActiveWindow(); }) && stop && stop->focusPolicy() & Qt::TabFocus,
	      "the bar cannot be given the keyboard, or its button not");
	ada->stop_screen();
	CHECK(!ada->screen_strip() && wait(1000, [&]() { return !red(); }), "stopped, the strip stays");
	(void)tell('q');
	other.waitForFinished(5000);
	for (QProcess *one : { &wm, &another }) {
		one->kill();
		one->waitForFinished(5000);
	}
	delete ada;
	printf("gui call_screen_test: %d checks of the strip under %s, %d failed\n", checks, name.constData(), failures);
	return failures != 0;
}
#endif

/* UNDER EACH WINDOW MANAGER there is here, and said of each there is not. */
static void strips(void)
{
#ifdef FZN_TEST_X11
	const QString twin = QStandardPaths::findExecutable("twin").isEmpty()
	                             ? QStandardPaths::findExecutable("twin", { "/opt/trinity/bin" })
	                             : QStandardPaths::findExecutable("twin");
	const QString xfwm = QStandardPaths::findExecutable("xfwm4");

	if (twin.isEmpty())
		printf("gui call_screen_test: no twin here: the strip was NOT tried under it\n");
	if (xfwm.isEmpty())
		printf("gui call_screen_test: no xfwm4 here: the strip was NOT tried under it\n");
	for (const QString &wm : { twin, xfwm.isEmpty() ? QString() : xfwm + " --compositor=on",
	                           xfwm.isEmpty() ? QString() : xfwm + " --compositor=off" }) {
		if (wm.isEmpty())
			continue;
		const int came = fzn_on_own_display({ "--strip", wm }, "1280x800x24", 360000);

		if (came == FZN_NO_XVFB) {
			printf("gui call_screen_test: no Xvfb here: the strip was NOT looked for on a display\n");
			return;
		}
		CHECK(came == 0, "the strip is not seen whatever is in front");
	}
#else
	printf("gui call_screen_test: no xcb here: the strip was NOT looked for on a display\n");
#endif
}

int main(int argc, char **argv)
{
#ifdef FZN_TEST_X11
	if (argc > 1 && !strcmp(argv[1], "--front")) {
		QApplication app(argc, argv);
		return front();
	}
	if (argc > 2 && !strcmp(argv[1], "--strip")) {
		QApplication app(argc, argv);
		return strip(QString::fromLocal8Bit(argv[2]));
	}
#endif
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_call_audio::set_test_no_devices();
	struct scripted at_ada, at_bob;
	struct line l;
	const std::vector<fzn_screen_feed::choice> choices = {
		{ QStringLiteral("The whole screen (1280 x 800)"), false, 0, QStringLiteral("one"), QRect(0, 0, 1280, 800) },
		{ QStringLiteral("Window: Letters & bills"), true, 0, QStringLiteral("Letters & bills"), QRect() },
	};

	/* A TILE ALONE: letters exactly; noise in what one frame holds; and one
	 * from somebody else larger than a tile, or of another format, refused. */
	{
		const QImage letters = a_screen(1280, 800, 1).copy(256, 128, 256, 128), noise = a_screen(256, 128, 1, true);
		QByteArray f = fzn_screen_tile_encode(letters, 8000);
		QImage back = fzn_screen_tile_decode(reinterpret_cast<const uint8_t *>(f.constData()), (size_t)f.size());

		CHECK(!f.isEmpty() && f.size() <= 8000 && back.convertToFormat(QImage::Format_RGB32) == letters,
		      "a tile of letters did not come back as it was");
		f = fzn_screen_tile_encode(noise, 8000);
		back = fzn_screen_tile_decode(reinterpret_cast<const uint8_t *>(f.constData()), (size_t)f.size());
		CHECK(!f.isEmpty() && f.size() <= 8000 && !back.isNull(), "a tile of noise was not made to fit one frame");
		f.clear();
		QBuffer buf(&f);
		buf.open(QIODevice::WriteOnly);
		QImage(5000, 5000, QImage::Format_Mono).save(&buf, "PNG");
		CHECK(fzn_screen_tile_decode(reinterpret_cast<const uint8_t *>(f.constData()), (size_t)f.size()).isNull(),
		      "a tile larger than any was unpacked");
		CHECK(fzn_screen_tile_decode(reinterpret_cast<const uint8_t *>("GIF89a....."), 11).isNull()
		              && fzn_screen_tile_decode(reinterpret_cast<const uint8_t *>("\x89"), 1).isNull(),
		      "what is no tile was read as one");

		/* A PICTURE AND NOTHING ELSE, sec 2182: whatever the capture says
		 * of itself is not in what this end makes, and what a peer packs
		 * beside a tile, or after its rows, is not unpacked. */
		QImage named = letters;
		named.setColorSpace(QColorSpace(QColorSpace::SRgb));
		named.setText("Title", "Letters");
		f = fzn_screen_tile_encode(named, 8000);
		for (const char *other : { "pHYs", "iCCP", "sRGB", "gAMA", "cHRM", "tEXt", "zTXt", "iTXt" })
			CHECK(!f.contains(other), "a tile made here holds more than its picture");
		CHECK(f.startsWith("\x89PNG") && fzn_screen_tile_decode(reinterpret_cast<const uint8_t *>(f.constData()), (size_t)f.size())
		                                             .convertToFormat(QImage::Format_RGB32)
		                                     == letters,
		      "a tile with only its picture in it was refused, or is another");
		const auto drawn = [](const QByteArray &b) {
			return !fzn_screen_tile_decode(reinterpret_cast<const uint8_t *>(b.constData()), (size_t)b.size()).isNull();
		};
		CHECK(!drawn(fzn_test_with(f, fzn_test_chunk("tEXt", QByteArray("k\0a", 3)))), "a tile with a text in it was drawn");
		CHECK(!drawn(fzn_test_with(f, fzn_test_text(7900000))), "a tile with 8 MB packed in a text was unpacked");
		CHECK(drawn(fzn_test_long_rows(98432)) && !drawn(fzn_test_long_rows(7900000)),
		      "a tile with 8 MB packed after its rows was unpacked, or one with its rows was not");
		QImage flat(256, 128, QImage::Format_RGB32);
		flat.fill(Qt::red);
		const QByteArray scans = fzn_test_scans(flat, 8000);
		CHECK(scans.size() > 7000 && drawn(fzn_test_saved(letters, "JPG", true)) && !drawn(scans),
		      "a tile with hundreds of scans was unpacked, or one in steps was not");
	}

	/* A PICTURE GIVEN BEFORE ANY WAS CHOSEN, and one after it was stopped, by
	 * whatever gives them: not sent, by the last place that could stop it. */
	{
		int sent = 0;
		fzn_call_screen alone([&sent](const uint8_t *, size_t, uint32_t) { return ++sent > 0; }, 8160);
		const auto ticks = [&alone](uint64_t from) {
			for (uint64_t t = from; t < from + 3000; t += 40)
				(void)alone.tick(t);
		};

		alone.show(a_screen(640, 480, 1));
		ticks(1000);
		CHECK(!sent && alone.own().isNull(), "a picture given before one was chosen was sent, or kept");
		alone.begin();
		ticks(5000);
		CHECK(!sent, "a picture given before one was chosen was sent once it was");
		alone.show(a_screen(640, 480, 1));
		ticks(9000);
		CHECK(sent > 4, "fixture: a screen shown");
		alone.end();
		sent = 0;
		alone.show(a_screen(640, 480, 2));
		ticks(13000);
		CHECK(sent == 3, "more than the end, said three times, went after it was stopped");
	}

	/* NOT OFFERED where there is no screen that can be shown. */
	fzn_call_bar *ada = made(&at_ada), *bob = made(&at_bob);
	snprintf(at_ada.live, sizeof at_ada.live, "1 " CALL ",up,1," BOB);
	snprintf(at_bob.live, sizeof at_bob.live, "1 " CALL ",up,1," CLEO);
	QStringList told;
	bool in_call = false;
	/* THIS MACHINE'S OWN LOCK is nobody's here. */
	fzn_screen_feed::set_test_locked([]() { return false; });
	ada->audio()->set_test_phone_call([&in_call]() { return in_call; });
	ada->on_log([&told](const QString &line) { told << line; });
	l.ada = channel(*ada, CALL);
	l.bob = channel(*bob, CALL);
	CHECK(l.ada >= 0 && l.bob >= 0 && ada->refresh() && bob->refresh(), "fixture: two bars in one call");
	CHECK(!fzn_screen_feed::offered() && !ada->buttons().contains("Screen..."),
	      "a screen was offered where none can be captured");
	fzn_screen_feed::set_test_choices(choices);
	CHECK(ada->refresh() && ada->buttons() == QStringList({ "Mute", "Camera", "Screen...", "Hang up" })
	              && !ada->screen_shown() && ada->screen_said().isEmpty(),
	      "a call up did not offer the screen, or began with it shown");

	/* NOTHING BEFORE SHE CHOSE: a picture of it at hand, the menu opened and
	 * put away, and nothing goes. */
	QStringList asked;
	int answer = -1;
	fzn_menu_set_exec([&](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
		asked.clear();
		for (QAction *a : menu->actions())
			asked << a->text();
		return answer < 0 ? nullptr : menu->actions().value(answer);
	});
	QPushButton *button = ada->findChild<QPushButton *>("call_bar_screen");
	const auto give = [&](const QImage &i) { ada->video()->screen_feed()->frame(i); };
	QImage shown = a_screen(1280, 800, 1);
	give(shown);
	button->click();
	give(shown);
	l.run(600);
	CHECK(asked == QStringList({ "What bob is to see:", "The whole screen (1280 x 800)", "Window: Letters && bills" }),
	      "the menu did not ask what bob is to see, naming each");
	CHECK(!ada->screen_shown() && !l.tiles && !l.others && !l.small && !l.over,
	      "something of the screen went before one was chosen");

	/* WHERE THE SYSTEM ASKS FIRST, Android's own question: not said to be shown, nor that an older
	 * program shows it small, before there is a picture; and a no leaves the camera on, as it was. */
	{
		QPushButton *camera = ada->findChild<QPushButton *>("call_bar_camera");
		const auto has = [&](const char *words) { return ada->buttons().contains(QLatin1String(words)); };

		fzn_screen_feed::set_test_asks(true);
		answer = 1;
		camera->click();
		CHECK(has("Stop camera"), "fixture: the camera on");
		button->click();
		CHECK(ada->screen_said() == "Nothing is shown to bob yet: this device asks you first." && has("Camera"),
		      "a screen is said to be shown while the system asks whether it may be");
		l.run(6500);
		CHECK(!ada->screen_said().contains("Nothing there has said"), "bob is said to have an older program, as nothing was sent");
		ada->findChild<QPushButton *>("call_bar_unshow")->click();
		CHECK(!ada->screen_shown() && has("Stop camera"), "the question let go of, the camera that was on is off");
		button->click();
		give(shown);
		CHECK(l.run(3000, [&]() { return ada->screen_said().startsWith("Your screen is shown to bob"); }),
		      "a screen that is shown after the yes is not said to be");
		ada->findChild<QPushButton *>("call_bar_unshow")->click();
		CHECK(!ada->screen_shown() && has("Camera"), "the camera came on by itself after a screen was shown");
		fzn_screen_feed::set_test_asks(false);
		CHECK(l.run(15000, [&]() { return !bob->their_screen() || bob->their_screen()->isHidden(); }), "fixture: bob sees it no more");
		l.forget();
	}

	/* CHOSEN: said in red, to whom and what, in the bar and above every other
	 * window; and bob sees it, each pixel. */
	answer = 1;
	button->click();
	CHECK(ada->screen_shown() && ada->screen_said() == "Your screen is shown to bob: The whole screen (1280 x 800)"
	              && ada->buttons() == QStringList({ "Mute", "Camera", "Stop showing", "Hang up" }),
	      "a screen shown was not said, to whom and what, with one button to stop it");
	{
		QWidget *strip = ada->screen_strip();
		const QLabel *words = strip ? strip->findChild<QLabel *>() : nullptr;

		CHECK(strip && strip->isWindow() && !strip->isHidden() && (strip->windowFlags() & Qt::WindowStaysOnTopHint)
		              && words && words->text() == ada->screen_said()
		              && strip->findChild<QPushButton *>("call_bar_strip_stop"),
		      "no strip above the other windows said the screen is shown, with its button");
	}
	/* NONE UNTIL THE CAPTURE GIVES ONE: the picture from before is not kept. */
	l.run(300);
	CHECK(!l.tiles && !l.small, "a picture of before the choice was sent after it");
	give(shown);
	const auto same = [&]() { return bob->video()->their_screen() == shown; };
	CHECK(l.run(15000, same), "bob does not see ada's screen as it is");
	CHECK(bob->their_screen() && !bob->their_screen()->isHidden() && ada->video()->screen()->seen(),
	      "bob's bar does not show it, or ada's was not told that he sees it");
	/* AS A PERSON SEES EITHER, a phone's width included: nothing cut. */
	for (fzn_call_bar *b : { ada, bob }) {
		for (int width : { 320, 1000 }) {
			const char *dir = getenv("FZN_SHOT_DIR");

			b->show();
			for (int turn = 0; turn < 2; turn++) {
				/* TWICE: the first lays it out for a phone, and only
				 * that is as narrow. */
				b->resize(width, 640);
				QCoreApplication::processEvents();
			}
			CHECK(b->width() == width && b->minimumSizeHint().width() <= width, "the bar does not fit its width");
			for (QPushButton *w : b->findChildren<QPushButton *>())
				CHECK(!w->isVisible() || w->width() >= w->minimumSizeHint().width(), "a button's words are cut");
			if (dir && *dir)
				(void)b->grab().save(QStringLiteral("%1/call_bar_screen_%2_%3.png")
				                             .arg(QString::fromUtf8(dir), b == ada ? "shown" : "seen")
				                             .arg(width));
		}
	}
	{
		const int was = l.tiles;

		l.run(1500);
		CHECK(l.tiles == was, "a screen that stands still is sent again");
	}

	/* AN OLDER PROGRAM is shown a small picture, never larger than a camera's,
	 * and so often that it leaves it standing (1.5 s). */
	l.forget();
	l.run(3000);
	CHECK(l.small >= 3 && !l.larger && l.small_apart < 1400, "an older program is not shown the screen small, all the while");

	/* A FIFTH LOST, with noise in it: what is letters is whole within seconds. */
	l.loss = 20;
	shown = a_screen(1280, 800, 2, true);
	give(shown);
	CHECK(l.run(20000, [&]() {
		      const QImage at_bobs = bob->video()->their_screen();
		      return at_bobs.copy(0, 128, 1280, 672) == shown.copy(0, 128, 1280, 672);
	      }),
	      "over a line that loses a fifth, bob never has the whole of it");
	l.loss = 0;

	/* LOOKED AT CLOSER: what is under the pointer stays there, no edge is
	 * passed, and a double press is its own size and back. */
	{
		fzn_screen_view *v = bob->their_screen();
		QWidget *c = v->canvas();

		v->resize(640, 440);
		QCoreApplication::processEvents();
		const QPointF at(c->width() * 0.25, c->height() * 0.5);
		const QPointF before = v->screen_at(at);
		const double whole = v->scale();

		CHECK(v->whole() && whole < 1 && v->screen_size() == QSize(1280, 800), "a screen is not first shown whole");
		QWheelEvent wheel(at, c->mapToGlobal(at), QPoint(), QPoint(0, 240), Qt::NoButton, Qt::NoModifier, Qt::NoScrollPhase,
		                  false);
		QCoreApplication::sendEvent(c, &wheel);
		CHECK(v->scale() > whole * 1.5 && (v->screen_at(at) - before).manhattanLength() < 2,
		      "the wheel does not bring it closer about the pointer");
		v->move_by(QPointF(100000, 100000));
		CHECK(v->screen_at(QPointF(0, 0)) == QPointF(0, 0), "it is moved past its edge");
		v->closer(1000, at);
		CHECK(v->scale() == FZN_SCREEN_VIEW_CLOSEST, "it comes closer without end");
		v->show_whole();
		QMouseEvent twice(QEvent::MouseButtonDblClick, at, c->mapToGlobal(at), Qt::LeftButton, Qt::LeftButton, Qt::NoModifier);
		QCoreApplication::sendEvent(c, &twice);
		CHECK(v->scale() > 0.999 && v->scale() < 1.001, "a double press is not its own size");
		/* EACH PIXEL THEN AS IT IS. */
		const QImage drawn = c->grab().toImage().convertToFormat(QImage::Format_RGB32);
		const QPoint corner = v->screen_at(QPointF(0, 0)).toPoint();
		int off = 0;
		for (int y = 10; y < 60; y++)
			for (int x = 10; x < 200; x++)
				off += drawn.pixel(x, y) != bob->video()->their_screen().pixel(corner.x() + x, corner.y() + y);
		CHECK(off < 190 * 50 / 50, "at its own size its pixels are not its pixels");
		QCoreApplication::sendEvent(c, &twice);
		CHECK(v->whole(), "a double press again is not the whole of it");
		bob->set_apart(true);
		CHECK(bob->apart() && v->window() != bob && v->window()->isVisible(), "it is not put in a window of its own");
		v->window()->close();
		QCoreApplication::processEvents();
		CHECK(!bob->apart() && v->window() == bob->window() && !v->isHidden(), "its window closed, it is not back in the bar");
	}

	/* A WINDOW WHOSE TITLE IS LONG, as a page may choose it, with no space to
	 * break it at: what stops it is on the screen all the same, in the strip
	 * and in the bar at a phone's width; and who sees it is still said. */
	{
		const QString title = QStringLiteral("https://example.org/") + QString(230, QLatin1Char('w'));

		CHECK(ada->show_screen({ QStringLiteral("Window: ") + title, true, 0, title, QRect() }), "fixture: a long title");
		QWidget *strip = ada->screen_strip();
		const QPushButton *stop = strip ? strip->findChild<QPushButton *>("call_bar_strip_stop") : nullptr;
		const QRect on = QGuiApplication::primaryScreen()->geometry();

		for (int turn = 0; turn < 2; turn++) {
			ada->resize(320, 640);
			QCoreApplication::processEvents();
		}
		CHECK(strip && strip->width() <= on.width() && on.contains(strip->geometry()) && stop
		              && stop->width() >= stop->minimumSizeHint().width()
		              && on.contains(QRect(stop->mapToGlobal(QPoint(0, 0)), stop->size())),
		      "a long title puts the strip's button off the screen");
		const QPushButton *unshow = ada->findChild<QPushButton *>("call_bar_unshow");
		CHECK(ada->width() == 320 && ada->minimumSizeHint().width() <= 320 && unshow->isVisible()
		              && ada->rect().contains(QRect(unshow->mapTo(ada, QPoint(0, 0)), unshow->size()))
		              && unshow->width() >= unshow->minimumSizeHint().width(),
		      "a long title puts the bar's button out of a phone's width");
		CHECK(ada->screen_said().startsWith("Your screen is shown to bob: Window: https://")
		              && strip->findChild<QLabel *>()->text().startsWith("Your screen is shown to bob"),
		      "with a long title it is not said who sees the screen");
		/* MOVED BACK with what it says, and with the screen it is on. */
		strip->move(-500, 40);
		ada->tick();
		CHECK(on.contains(strip->geometry()), "the strip, off its screen, is not brought back");
		if (const char *dir = getenv("FZN_SHOT_DIR")) {
			(void)ada->grab().save(QStringLiteral("%1/call_bar_long_320.png").arg(QString::fromUtf8(dir)));
			(void)strip->grab().save(QStringLiteral("%1/call_strip_long.png").arg(QString::fromUtf8(dir)));
		}
		ada->resize(1000, 700);
		CHECK(ada->show_screen(choices[0]), "fixture: shown as before");
		give(shown);
		CHECK(l.run(15000, [&]() { return ada->video()->screen()->seen() && bob->their_screen(); }), "fixture: seen as before");
	}

	/* STOPPED, by one press: nothing of it goes any more, whatever the capture
	 * still gives; and bob's view is gone with the word. */
	l.run(200);
	l.forget();
	ada->findChild<QPushButton *>("call_bar_unshow")->click();
	give(a_screen(1280, 800, 3));
	CHECK(!ada->screen_shown() && ada->screen_said().isEmpty() && !ada->screen_strip()
	              && ada->buttons().contains("Screen..."),
	      "stopped, it is still said to be shown");
	ada->video()->screen_tick();
	l.run(1500);
	CHECK(!l.tiles && !l.small && !l.others && l.over >= 2, "something of the screen went after it was stopped");
	CHECK(!bob->their_screen() && bob->video()->their_screen().isNull(), "bob still sees a screen that is shown no more");

	/* AND EVERY OTHER WAY IT ENDS. */
	const auto again = [&]() {
		ada->refresh();
		if (!ada->show_screen(choices[1]))
			return false;
		give(shown);
		if (!l.run(3000, [&]() { return l.tiles > 0; }))
			return false;
		return ada->screen_shown();
	};
	const auto ended = [&]() {
		const bool is = !ada->screen_shown() && ada->screen_said().isEmpty() && !ada->screen_strip();

		l.run(50);
		l.forget();
		give(a_screen(1280, 800, 4));
		l.run(400);
		const bool silent = !l.tiles && !l.small && !l.others;
		l.forget();
		return is && silent;
	};
	l.forget();
	CHECK(again() && ada->screen_said() == "Your screen is shown to bob: Window: Letters & bills", "fixture: a window shown");
	ada->screen_strip()->close();
	QCoreApplication::processEvents();
	CHECK(ended(), "the strip closed, the screen is shown with nothing above it to say so");
	CHECK(again(), "fixture: shown again");
	ada->screen_strip()->findChild<QPushButton *>("call_bar_strip_stop")->click();
	CHECK(ended(), "the strip's button does not stop it");
	CHECK(again(), "fixture: shown again");
	ada->findChild<QPushButton *>("call_bar_camera")->click();
	CHECK(ended(), "the camera turned on, the screen goes on beside it");
	ada->set_camera(false);
	{
		bool locked = false;

		fzn_screen_feed::set_test_locked([&locked]() { return locked; });
		CHECK(again(), "fixture: shown again");
		ada->video()->screen_feed()->look_at_lock();
		CHECK(ada->screen_shown(), "it ended with the screen not locked");
		locked = true;
		ada->video()->screen_feed()->look_at_lock();
		CHECK(ended() && ada->said().contains("locked") && told.last().contains("locked"),
		      "the screen locked, it is still shown, or nobody was told why not");
		fzn_screen_feed::set_test_locked([]() { return false; });
	}
	{
		CHECK(again(), "fixture: shown again");
		in_call = true;
		for (int i = 0; i < 120; i++)
			ada->audio()->tick((uint64_t)(1000 + 20 * i));
		CHECK(ada->audio()->away(), "fixture: the phone in a call of its own");
		ada->tick();
		CHECK(ended() && ada->said().contains("shown no more"), "held for the phone's own call, the screen is still shown");
		in_call = false;
		for (int i = 0; i < 120; i++)
			ada->audio()->tick((uint64_t)(5000 + 20 * i));
	}
	/* ANOTHER CALL ANSWERED OVER IT. */
	CHECK(again(), "fixture: shown again");
	snprintf(at_ada.live, sizeof at_ada.live, "2 " CALL ",up,1," BOB " " SECOND ",ringing-in,1," CLEO);
	CHECK(ada->refresh() && ada->screen_shown(), "a call ringing here ended it, before it was answered");
	(void)ada->answer();
	CHECK(ended(), "another call answered, the screen is still shown to the one before");
	snprintf(at_ada.live, sizeof at_ada.live, "1 " CALL ",up,1," BOB);
	/* CHOSEN FOR A CALL THAT ENDED while the menu stood. */
	fzn_menu_set_exec([&](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
		snprintf(at_ada.live, sizeof at_ada.live, "1 " SECOND ",up,1," CLEO);
		ada->refresh();
		close(l.ada);
		l.ada = channel(*ada, SECOND);
		return menu->actions().value(1);
	});
	ada->refresh();
	if (!ada->video()->running() || ada->video()->id() != CALL)
		l.ada = channel(*ada, CALL);
	ada->ask_screen();
	CHECK(ada->video()->running() && ada->video()->id() == SECOND, "fixture: another call up, which could be shown it");
	CHECK(!ada->screen_shown(), "a screen chosen for one call is shown to another");
	/* THE CHANNEL GONE: not shown again when there is another. */
	snprintf(at_ada.live, sizeof at_ada.live, "1 " CALL ",up,1," BOB);
	close(l.ada);
	l.ada = channel(*ada, CALL);
	l.forget();
	CHECK(again(), "fixture: shown on a new channel");
	close(l.ada);
	l.ada = -1;
	l.run(200);
	CHECK(!ada->screen_shown() && !ada->screen_strip(), "its channel gone, the screen is still said to be shown");
	l.ada = channel(*ada, CALL);
	CHECK(ended(), "a channel opened again shows the screen of before");
	/* AND THE CALL OVER. */
	CHECK(again(), "fixture: shown again");
	snprintf(at_ada.live, sizeof at_ada.live, "0");
	ada->refresh();
	CHECK(!ada->screen_shown() && !ada->screen_strip() && ada->buttons().isEmpty(), "the call over, the screen is still shown");

	/* NOBODY SAID THEY SEE IT: a program from before, as a rule, and said. */
	snprintf(at_ada.live, sizeof at_ada.live, "1 " CALL ",up,1," BOB);
	l.bob_answers = false;
	l.ada = channel(*ada, CALL);
	l.forget();
	CHECK(again() && !ada->screen_said().contains("older"), "fixture: shown to an older program");
	ada->set_now(NOW + FZN_CALL_BAR_UNSEEN_S);
	ada->tick();
	CHECK(ada->screen_said().contains("An older program shows it small."),
	      "ada was not told that nobody said they see it");

	/* WHAT LIES OVER A WINDOW IS A HOLE IN IT, where the desktop does not
	 * draw each window apart: said where a window is chosen, and only there. */
	fzn_menu_set_exec([&](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
		asked.clear();
		for (QAction *a : menu->actions())
			asked << a->text();
		return nullptr;
	});
	fzn_screen_feed::set_test_holes(true);
	ada->ask_screen();
	CHECK(asked.size() == 4 && asked[2] == "Keep a window you show in front: what lies over it may be blank for them.",
	      "nobody is told that a window under another has a hole in it");
	fzn_screen_feed::set_test_choices({ choices[0] });
	ada->ask_screen();
	CHECK(asked.size() == 2, "it is told where there is no window to choose");
	fzn_screen_feed::set_test_choices(choices);
	fzn_screen_feed::set_test_holes(false);
	ada->ask_screen();
	CHECK(asked.size() == 3, "it is told where each window is drawn apart");

	/* GONE WHILE ITS MENU STOOD, as a program that closes the window from
	 * another event does: nothing is shown, and the program goes on. */
	fzn_menu_set_exec([&](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
		QAction *any = menu->actions().value(1);

		delete ada;
		ada = nullptr;
		return any;
	});
	ada->stop_screen();
	ada->ask_screen();
	CHECK(!ada, "fixture: the bar gone under its menu");

	/* AND THE SAME WITH A MENU OF QT'S OWN, which goes with it. */
	fzn_menu_set_exec(nullptr);
	{
		struct scripted at_eve;
		fzn_call_bar *eve = made(&at_eve);
		QElapsedTimer t;
		QTimer late;

		snprintf(at_eve.live, sizeof at_eve.live, "1 " CALL ",up,1," BOB);
		const int end = channel(*eve, CALL);
		(void)eve->refresh();
		eve->show();
		QTimer::singleShot(300, [&eve]() {
			delete eve;
			eve = nullptr;
		});
		late.setSingleShot(true);
		QObject::connect(&late, &QTimer::timeout, []() {
			if (QWidget *menu = QApplication::activePopupWidget())
				menu->close();
		});
		late.start(8000);
		t.start();
		eve->ask_screen();
		CHECK(!eve && t.elapsed() < 5000, "the bar gone, its menu stands until it is pressed");
		close(end);
	}

	/* GONE WITH THE BAR. */
	delete ada;
	delete bob;
	fzn_menu_set_exec(nullptr);

	strips();

	if (failures) {
		fprintf(stderr, "gui call_screen_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui call_screen_test: all %d checks passed\n", checks);
	return 0;
}
