/*
 * pair_view_test -- the joining half on its own, sec 2004, against a scripted
 * node behind the ask callback: a code typed (by the call, by Join, by Enter)
 * handed to the node and the join seen once this host serves under another
 * user; the keys then read and handed on once; a code of the wrong shape and
 * one the node refuses said, nothing joined; a join asked about a while said
 * so, and given up after the node's five minutes; a join seen while the keys
 * cannot be read yet not taken as joined; one its host refused said at once, in
 * its words (sec 2035). And the camera's path where the
 * build reads codes: a code in a frame handed to the feed as a camera would,
 * joined with and the camera stopped; a refused camera said; and a build
 * without a camera saying so on its button.
 *
 * SEC 2042: every ask off the window's thread -- a node that holds each line
 * two seconds leaves join and a look back at once and a timer firing, the
 * scripted node here never called off the window without ask_from_threads;
 * a node whose `get join` says idle ends the looking, the fifteen minutes
 * otherwise; a code of the app's own kind taken by on_code, typed and
 * scanned; the app's words for where a code comes from; the camera on the
 * back; and the camera stopping by itself, said.
 */

#include "../camera_feed.h"
#include "../pair_view.h"
#include "shot.h"
#include "font_scale.h"
extern "C" {
#include "../../qr/qr.h"
}

#include <QApplication>
#include <QElapsedTimer>
#include <QTimer>
#include <QImage>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QThread>

#include <atomic>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                    \
	do {                                                                                 \
		checks++;                                                                    \
		if (!(cond)) {                                                               \
			failures++;                                                          \
			fprintf(stderr, "  FAIL pair_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                            \
	} while (0)

#define HOST "d1d1000000000000000000000000000000000000000000000000000000000001"
#define USER "e2e2000000000000000000000000000000000000000000000000000000000002"

/* JOINED AFTER this many looks at who this host serves as; the join refused;
 * the identity of the wrong shape this many times once joined. */
static int joined_after, refuse_join, asks, bad_ask, refused_after;
static char last[200];
/* WHAT `get join` SAYS; and how often the node was called off the window's
 * thread, which a program's own ask never is unless it says it may be. */
static const char *join_said = "asking";
/* AND WHAT IT WAS ASKED BY, with the code whose join it is; and `add join`'s answer. */
static char asked_how[200];
static const char *join_word = "ok";
static int off_window;

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (QThread::currentThread() != qApp->thread())
		off_window++;
	/* REFUSED BY THE CODE'S HOST after this many looks, sec 2035: its words;
	 * otherwise what `get join` is set to say. */
	if (!strncmp(line, "get join", 8)) {
		snprintf(asked_how, sizeof asked_how, "%s", line);
		if (refused_after > 0 && --refused_after == 0)
			return (size_t)snprintf(reply, cap, "ok refused this device is already paired here: reset it first, "
			                                    "then join it with a new code\n");
		return (size_t)snprintf(reply, cap, "ok %s\n", join_said);
	}
	if (!strcmp(line, "get identity")) {
		if (++asks == bad_ask)
			return (size_t)snprintf(reply, cap, "ok %s\n", HOST);
		if (joined_after-- > 0)
			return (size_t)snprintf(reply, cap, "ok %s %s\n", HOST, HOST);
		return (size_t)snprintf(reply, cap, "ok %s %s\n", HOST, USER);
	}
	snprintf(last, sizeof last, "%s", line);
	if (refuse_join && !strncmp(line, "add join ", 9))
		return (size_t)snprintf(reply, cap, refuse_join == 2 ? "malformed that is not an invite\n" : "error that code has run out\n");
	return (size_t)snprintf(reply, cap, "%s\n", strncmp(line, "add join ", 9) ? "ok" : join_word);
}

/* A NODE THAT HOLDS EACH LINE while `holding`, two seconds at the most, as
 * one busy or waiting on a machine that is off; called off the window's
 * thread, as its program said it may be. */
static std::atomic<bool> holding;
static std::atomic<int> slow_off_window;

static size_t slow_node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (QThread::currentThread() != qApp->thread())
		slow_off_window++;
	for (int i = 0; i < 200 && holding; i++)
		QThread::msleep(10);
	if (!strncmp(line, "get join", 8))
		return (size_t)snprintf(reply, cap, "ok asking\n");
	if (!strcmp(line, "get identity"))
		return (size_t)snprintf(reply, cap, "ok %s %s\n", HOST, HOST);
	return (size_t)snprintf(reply, cap, "ok\n");
}

/* WHAT WAS ASKED OFF THE WINDOW'S THREAD LANDS: the events run until the view
 * has nothing out, five seconds at the most. */
static void settle(fzn_pair_view *v)
{
	QElapsedTimer t;

	t.start();
	/* WOKEN BY WHAT A THREAD POSTS, or by the view's own timer a second on. */
	while (v->busy() && t.elapsed() < 5000)
		QCoreApplication::processEvents(QEventLoop::AllEvents | QEventLoop::WaitForMoreEvents);
	QCoreApplication::processEvents();
}

/* A LOOK, as the view's timer makes one, landed: whether it was asked. One the
 * timer made first is let land, and this one asked after it. */
static bool look(fzn_pair_view *v)
{
	bool asked = v->poll_join();

	if (!asked && v->busy()) {
		settle(v);
		asked = v->poll_join();
	}

	settle(v);
	return asked;
}

/* THE EVENTS RUN for `ms`, the view's timers with them. */
static void wait_ms(int ms)
{
	QElapsedTimer t;

	t.start();
	while (t.elapsed() < ms) {
		QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
		QThread::msleep(2);
	}
}

/* A CODE AS A CAMERA WOULD SEE IT: drawn by this tree's encoder, each
 * module SCALE pixels, with the quiet zone the standard asks. */
static QImage drawn(const char *text, int scale)
{
	static uint8_t modules[177u * 177u];
	size_t size = 0;

	if (fzn_qr_encode(text, strlen(text), FZN_QR_LEVEL_M, modules, sizeof(modules), &size) != FZN_QR_OK)
		return QImage();
	int side = (int)(size + 2u * FZN_QR_QUIET) * scale;
	QImage img(side, side, QImage::Format_RGB32);
	img.fill(Qt::white);
	for (size_t y = 0; y < size; y++)
		for (size_t x = 0; x < size; x++)
			if (modules[y * size + x])
				for (int dy = 0; dy < scale; dy++)
					for (int dx = 0; dx < scale; dx++)
						img.setPixel((int)(x + FZN_QR_QUIET) * scale + dx,
						             (int)(y + FZN_QR_QUIET) * scale + dy, 0xff000000u);
	return img;
}

template <class T> static T *named(QWidget *v, const char *name)
{
	for (T *w : v->findChildren<T *>())
		if (w->accessibleName() == QLatin1String(name))
			return w;
	return nullptr;
}

/* A NODE WITH A NAME OR NONE, sec 2208: what it is told in order, and its name as set. */
static QStringList named_lines;
static QString named_as;

static size_t named_node(void *ctx, const char *line, char *reply, size_t cap)
{
	const QString said = QString::fromUtf8(line);

	(void)ctx;
	if (said.startsWith("get schema host/name"))
		return (size_t)snprintf(reply, cap, "ok host/name,text,host,1,32,-,-,safe,name\n");
	if (said.startsWith("get setting here host/name"))
		return named_as.isEmpty() ? (size_t)snprintf(reply, cap, "ok absent\n")
		                          : (size_t)snprintf(reply, cap, "ok host host %s\n", qPrintable(named_as));
	if (said == "get identity")
		return (size_t)snprintf(reply, cap, "ok %s %s\n", HOST, HOST);
	if (said.startsWith("set setting host host/name ")) {
		named_as = said.mid(27);
		named_lines << "name " + named_as;
	}
	if (said.startsWith("add join"))
		named_lines << "join";
	return (size_t)snprintf(reply, cap, "ok\n");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_pair_view v(node, nullptr);
	QString told_user, told_host;
	int told = 0;

	v.on_joined([&](const QString &user, const QString &host) {
		told++;
		told_user = user;
		told_host = host;
	});

	/* WHAT JOINING IS FOR is said before anything is typed, and an app's
	 * own words take its place. */
	{
		bool said = false;

		for (QLabel *l : v.findChildren<QLabel *>())
			said |= l->text().contains("made on one of them");
		CHECK(said, "the view did not say what joining is for");
		v.set_intro("This phone shows the disks of your machines once it is one of them.");
		said = false;
		for (QLabel *l : v.findChildren<QLabel *>())
			said |= l->text().startsWith("This phone shows the disks");
		CHECK(said, "an app's own words for joining were not shown");
	}

	/* SEC 2042: A NODE THAT WAITS FREEZES NOTHING. Each line held two
	 * seconds: join and a look come back at once, a timer fires meanwhile,
	 * and what they found lands after. */
	{
		fzn_pair_view slow(slow_node, nullptr);
		QElapsedTimer t;
		bool fired = false;

		slow.ask_from_threads(true);
		holding = true;
		t.start();
		const bool asked = slow.join("FZI1:SLOWNODE");
		const qint64 back_in = t.elapsed();

		CHECK(asked && back_in < 300 && slow.busy() && slow.joining(),
		      "join waited on a slow node on the window's thread");
		QTimer::singleShot(100, [&]() { fired = true; });
		while (!fired && t.elapsed() < 400)
			QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
		CHECK(fired && slow.busy(), "the window did not run while the node held the join");
		holding = false;
		settle(&slow);
		CHECK(!slow.busy() && slow.status().contains("few minutes") && slow_off_window > 0,
		      "the slow node's answer did not land, or was asked on the window's thread");
		holding = true;
		t.restart();
		CHECK(slow.poll_join() && t.elapsed() < 300 && slow.busy(), "a look waited on a slow node");
		CHECK(!slow.poll_join(), "a second look was asked over one still out");
		holding = false;
		settle(&slow);
		CHECK(!slow.busy() && slow.joining() && slow.user_key().isEmpty(), "a slow look did not land");
		/* A VIEW GONE WITH A LOOK OUT is not posted to. */
		holding = true;
		(void)slow.poll_join();
	}
	holding = false;
	QThread::msleep(100);
	QCoreApplication::processEvents();

	/* A TYPED CODE JOINS: handed over trimmed, not joined at the first look,
	 * joined at the second, and the keys handed on once. */
	joined_after = 2;
	CHECK(v.join("  FZI1:WXYZ  ") && v.joining(), "a typed code was not handed over");
	settle(&v);
	CHECK(!strcmp(last, "add join FZI1:WXYZ") && v.joining() && v.status().contains("few minutes"),
	      "a typed code was not handed to the node, or not said so");
	CHECK(look(&v) && !told, "this host was read as joined while serving as before");
	CHECK(look(&v) && v.status() == "This device is one of your hosts now." && !v.joining(),
	      "the join was not seen once this host served under the user");
	CHECK(told == 1 && told_user == USER && told_host == HOST && v.user_key() == USER && v.host_key() == HOST,
	      "the keys served under were not handed on once joined");
	CHECK(!look(&v) && told == 1, "a join already seen was looked at again, or told twice");

	/* A CODE OF THE WRONG SHAPE is said and nothing asked; one the node
	 * refuses is said in the node's words. */
	last[0] = '\0';
	CHECK(!v.join("ABCD") && !last[0] && v.status().contains("not a join code") && !v.joining() && !v.busy(),
	      "a code of the wrong shape was handed over, or not said");
	CHECK(v.status().contains("Make a code"), "a code of the wrong shape did not say where one comes from");
	refuse_join = 1;
	CHECK(v.join("FZI1:OLDCODE"), "a code was not handed over");
	settle(&v);
	CHECK(!strcmp(last, "add join FZI1:OLDCODE") && v.status() == "that code has run out" && !v.joining(),
	      "a code the node refused was not said in its words");
	refuse_join = 2;
	CHECK(v.join("FZI1:CUTSHO"), "a code was not handed over");
	settle(&v);
	CHECK(v.status() == "That code is not whole. Copy it again from its first letter to its last." && !v.joining(),
	      "of a code cut short nothing a person can act on was said");
	refuse_join = 0;

	/* BY JOIN AND BY ENTER, as a person does; Enter not again while asking. */
	{
		QLineEdit *field = named<QLineEdit>(&v, "A code from another of your hosts");
		QPushButton *join = named<QPushButton>(&v, "Join with that code");

		joined_after = 2;
		last[0] = '\0';
		if (field && join) {
			field->setText("FZI1:CLICKED");
			join->click();
		}
		CHECK(field && join && !join->isEnabled(), "Join stayed on while handing a code over");
		settle(&v);
		CHECK(field && join && !strcmp(last, "add join FZI1:CLICKED") && !join->isEnabled(),
		      "Join did not hand the typed code over, or stayed on while asking");
		last[0] = '\0';
		if (field)
			Q_EMIT field->returnPressed();
		settle(&v);
		CHECK(!last[0], "Enter asked again while a join was already asking");
		CHECK(look(&v) && look(&v) && told == 2 && join && join->isEnabled(),
		      "the join by Join was not seen");
		joined_after = 2;
		if (field) {
			field->setText("FZI1:ENTERED");
			Q_EMIT field->returnPressed();
		}
		settle(&v);
		CHECK(field && !strcmp(last, "add join FZI1:ENTERED"), "Enter in the code's field did nothing");
		CHECK(look(&v) && told == 2 && look(&v) && told == 3, "the join by Enter was not seen");
	}

	/* JOINED BUT THE KEYS NOT READ YET -- the node starting again -- is
	 * still asking; the next look that reads them is the join. */
	joined_after = 2;
	/* THE FOURTH ASK: begin, a look, the look that sees it, then the keys. */
	bad_ask = asks + 4;
	told = 0;
	CHECK(v.join("FZI1:RESTARTS"), "a code was not handed over");
	settle(&v);
	CHECK(look(&v) && !told, "the join was seen at the first look");
	CHECK(look(&v) && v.joining() && !told, "a join was taken with its keys unread");
	CHECK(look(&v) && told == 1 && told_user == USER, "the join was not seen once its keys read");

	/* A WHILE, then the node's fifteen minutes: asked whether the host can be
	 * reached, then given up and said so -- not at five minutes, as before
	 * sec 2042, while the node still asks. */
	{
		int looks = 0;

		joined_after = 100000;
		CHECK(v.join("FZI1:FARAWAY"), "a code was not handed over");
		settle(&v);
		while (looks < 20 && v.joining()) {
			(void)look(&v);
			looks++;
		}
		CHECK(looks == 20 && v.status().contains("Still asking") && v.joining(),
		      "a join asked about a while was not said to be still asking");
		while (looks < 2000 && v.joining()) {
			(void)look(&v);
			looks++;
		}
		CHECK(looks > 300 && looks <= 900 && v.status().contains("did not answer") && !v.joining() && told == 1,
		      "a join was not looked at for the node's fifteen minutes, or not given up then");
		if (looks <= 300 || looks > 900)
			fprintf(stderr, "  given up after %d looks\n", looks);
		joined_after = 0;
	}

	/* THE NODE STOPPED ASKING, its `get join` idle: the looking ends at that
	 * look, said; and a node that joined between the look and `get join` is
	 * the join, not a giving up. */
	{
		joined_after = 100000;
		join_said = "asking";
		CHECK(v.join("FZI1:GIVENUP"), "a code was not handed over");
		settle(&v);
		CHECK(look(&v) && v.joining(), "a node still asking was taken as stopped");
		join_said = "idle";
		CHECK(look(&v) && !v.joining() && v.status().contains("did not answer") && told == 1,
		      "a node that stopped asking was looked at on, or the end not said");
		join_said = "asking";
		joined_after = 2;
		CHECK(v.join("FZI1:JUSTJOINED"), "a code was not handed over");
		settle(&v);
		join_said = "idle";
		CHECK(look(&v) && !v.joining() && told == 2 && v.status() == "This device is one of your hosts now.",
		      "a node that joined as it stopped asking was said to have given up");
		join_said = "asking";
		joined_after = 0;
	}

	/* REFUSED BY THE CODE'S HOST, sec 2035: said at once in its words, with what to do, and
	 * nothing more asked -- where it waited the node's minutes for "did not answer". Read
	 * from the same `get join` as the node's stopping, sec 2042. */
	{
		joined_after = 100000;
		join_said = "asking";
		refused_after = 3;
		const int told_before = told;
		CHECK(v.join("FZI1:JOINEDBEFORE"), "a code was not handed over");
		settle(&v);
		CHECK(look(&v) && look(&v) && v.joining(), "a join was given up before its host refused it");
		CHECK(look(&v) && !v.joining() && v.status().contains("would not let this device in")
		              && v.status().contains("reset it first") && told == told_before,
		      "a join its host refused was not said at once, in its words");
		CHECK(!v.poll_join() && !v.joining(), "a join refused was looked at again");
		joined_after = 0;
		refused_after = 0;
	}

	/* ANOTHER CODE GIVEN FROM ELSEWHERE, sec 2189: said, with nothing more looked at, where the
	 * other's end was read as this one's; and one that took another's place says that. */
	{
		joined_after = 100000;
		join_word = "ok asking in place of another code";
		CHECK(v.join("FZI1:FIRSTOFTWO"), "a code was not handed over");
		settle(&v);
		CHECK(v.joining() && v.status().contains("taken its place"), "a code in place of another was not said to be");
		join_word = "ok";
		join_said = "replaced";
		CHECK(look(&v) && !v.joining() && v.status().contains("Another code was given") && !strcmp(asked_how, "get join FZI1:FIRSTOFTWO"),
		      "a join whose code another took the place of was looked at on, or not said");
		join_said = "asking";
		joined_after = 0;
	}

	/* A CODE OF THE APP'S OWN KIND, sec 2042: offered first, typed or
	 * scanned, taken, nothing asked of the node and nothing said; one it
	 * leaves goes on as before. */
	{
		QByteArray taken;
		QLineEdit *field = named<QLineEdit>(&v, "A code from another of your hosts");

		v.on_code([&](const QByteArray &code) {
			if (!code.startsWith("FZL1:"))
				return false;
			taken = code;
			return true;
		});
		last[0] = '\0';
		if (field)
			field->setText("  FZL1:VISITCODE ");
		CHECK(v.join(field ? field->text() : QString()) && taken == "FZL1:VISITCODE" && !last[0] && !v.busy()
		              && !v.joining() && v.status().isEmpty() && field && field->text().isEmpty(),
		      "a typed code of the app's kind was not handed to it alone");
		CHECK(!v.join("ABCD") && v.status().contains("not a join code"), "a code nobody takes was not refused");
#ifdef FZN_QR_DECODE_ON
		taken.clear();
		CHECK(v.scan_frame(drawn("FZL1:SCANNEDVISIT", 4)) && taken == "FZL1:SCANNEDVISIT" && !last[0]
		              && !v.joining(),
		      "a scanned code of the app's kind was not handed to it");
#endif
		joined_after = 2;
		CHECK(v.join("FZI1:STILLJOINS"), "a join code was taken by an app that leaves it");
		settle(&v);
		CHECK(!strcmp(last, "add join FZI1:STILLJOINS"), "a join code the app left was not joined with");
		CHECK(look(&v) && look(&v) && told == 3, "the join the app left was not seen");
		joined_after = 0;
		v.on_code(nullptr);
	}

#ifdef FZN_QR_DECODE_ON
	/* THE CAMERA'S PATH: a frame handed to the feed as the camera hands one,
	 * its code joined with; the frames after it, the same code, take
	 * nothing while the join asks. */
	CHECK(v.can_scan(), "a build with quirc said it cannot scan");
	joined_after = 2;
	last[0] = '\0';
	v.camera()->frame(drawn("FZI1:CAMERACODE234", 4));
	settle(&v);
	CHECK(!strcmp(last, "add join FZI1:CAMERACODE234") && v.joining() && !v.camera_running(),
	      "a code the camera read was not joined with");
	last[0] = '\0';
	QThread::msleep(150);
	v.camera()->frame(drawn("FZI1:ANOTHERCODE", 4));
	settle(&v);
	CHECK(!last[0], "a second code was taken while a join was under way");
	{
		QLineEdit *field = named<QLineEdit>(&v, "A code from another of your hosts");

		CHECK(field && field->text() == "FZI1:CAMERACODE234",
		      "a code read while a join was under way took the place of the one being joined with");
	}
	CHECK(look(&v) && look(&v) && told == 4, "the camera's join was not seen");
	/* ANOTHER KIND OF CODE is said, with where a join code comes from: by
	 * default fuzznet's own words, an app's own once given. */
	CHECK(!v.scan_frame(drawn("HELLO", 4)) && v.status().contains("not a join code")
	              && v.status().contains("Scan the code shown under \"Make a code\" on your other host."),
	      "another kind of code was not said to be no join code");
	v.set_where("the code `ncfg pair` prints on the machine");
	CHECK(!v.scan_frame(drawn("HELLO", 4)) && v.status() == "That code is not a join code. Scan the code `ncfg pair` prints on the machine.",
	      "the app's words for where a code comes from were not said");
	CHECK(!v.join("ABCD") && v.status().contains("`ncfg pair`"), "a typed code did not say the app's words");
	v.set_where(QString());
	CHECK(!v.scan_frame(drawn("HELLO", 4)) && v.status().contains("Make a code"), "the default words did not come back");
	/* PICTURES WITH NO CODE are counted a second at a time, so a camera
	 * not yet aimed is told from one that is not working. */
	{
		QImage blank(320, 240, QImage::Format_RGB32);

		blank.fill(Qt::white);
		for (int i = 0; i < 8; i++) {
			QThread::msleep(130);
			v.camera()->frame(blank);
		}
		CHECK(v.status().contains("picture(s) looked at"), "the pictures looked at were not counted");
	}
#else
	CHECK(!v.can_scan() && !v.scan_frame(drawn("FZI1:SCANNEDCODE234", 4))
	              && v.status().contains("cannot read a code"),
	      "a build without quirc did not say it cannot scan");
#endif

	/* THE CAMERA ON THE BACK, sec 2042: the view asks for it, and the back
	 * one is chosen wherever it is listed; with none, the default. */
	CHECK(v.camera()->back(), "the view did not ask for the camera on the back");
	CHECK(fzn_camera_feed::chosen({ 2, 1 }, 0, true) == 1 && fzn_camera_feed::chosen({ 2, 0 }, 0, true) == 0
	              && fzn_camera_feed::chosen({ 1, 2 }, 1, false) == 1 && fzn_camera_feed::chosen({}, -1, true) == -1,
	      "the camera on the back was not chosen where there is one, or chosen where not asked");

	/* THE CAMERA STOPS BY ITSELF, sec 2042, said; one the person stopped
	 * first is not said to have found nothing. */
	if (fzn_pair_view::can_scan()) {
		fzn_camera_feed::set_test_opens(true);
		v.set_scan_for(200);
		CHECK(v.scan_camera() && v.camera_running(), "a camera that opens did not start");
		wait_ms(400);
		CHECK(!v.camera_running() && v.status() == "No code found. Move closer, and press Scan again.",
		      "the camera did not stop by itself, or not say so");
		CHECK(v.scan_camera() && v.camera_running(), "the camera did not start again");
		v.stop_camera();
		wait_ms(400);
		CHECK(!v.camera_running() && !v.status().contains("No code found"),
		      "a camera the person stopped was said to have found nothing");
		v.set_scan_for(0);
		fzn_camera_feed::set_test_opens(false);
	}

	/* A CAMERA THE PLATFORM REFUSES is said, not silently off. */
	fzn_camera_feed::set_test_refused(true);
	CHECK(!v.scan_camera() && v.status().contains("not allowed") && !v.camera_running(),
	      "a refused camera was not said so");
	fzn_camera_feed::set_test_refused(false);
	/* A BUILD WITHOUT ONE says so on its button rather than greying it
	 * with no reason; with one, the button is there to press. */
	{
		QPushButton *scan = named<QPushButton>(&v, "Join with a code the camera sees");

		CHECK(scan && scan->isEnabled() == fzn_pair_view::can_scan_camera()
		              && (fzn_pair_view::can_scan_camera() || !scan->toolTip().isEmpty()),
		      "the camera's button did not follow the build, or said nothing why");
#ifndef FZN_CAMERA_ON
		CHECK(!v.scan_camera() && v.status().contains("no camera"), "a build without a camera did not say so");
#endif
	}

	/* A NAME BEFORE THE CODE, sec 2208: what is in the field is set first, so that the code's host
	 * lists this device by it at once. */
	{
		fzn_pair_view fresh(named_node, nullptr);

		fresh.set_name_text("anna");
		CHECK(fresh.join("FZI1:NAMED"), "a code was not handed over");
		settle(&fresh);
		CHECK(named_lines == QStringList({ "name anna", "join" }), qPrintable("not named, then joined: " + named_lines.join(" | ")));

		/* ONE IT HAS ALREADY is shown, and not written over by what the system calls it. */
		named_lines.clear();
		named_as = "bosse";
		fzn_pair_view again(named_node, nullptr);
		again.show();
		settle(&again);
		CHECK(again.name_text() == "bosse", qPrintable("its own name was not shown: " + again.name_text()));
		CHECK(again.join("FZI1:AGAIN"), "a code was not handed over");
		settle(&again);
		CHECK(named_lines == QStringList("join") && named_as == "bosse", "a device with a name was named again");

		/* ONE WHOSE NAME WAS NEVER READ keeps it too: a code scanned before the view was shown. */
		named_lines.clear();
		fzn_pair_view unseen(named_node, nullptr);
		CHECK(unseen.join("FZI1:UNSEEN"), "a code was not handed over");
		settle(&unseen);
		CHECK(named_lines == QStringList("join"), "the system's name was put over the one it had");

		/* TOO LONG is said, and nothing sent; none is no reason not to join; and a program that asks
		 * for a name itself has no field. */
		named_lines.clear();
		fzn_pair_view other(named_node, nullptr);
		other.set_name_text(QString(33, QLatin1Char('x')));
		CHECK(!other.join("FZI1:LONG") && other.status().contains("at most 32") && named_lines.isEmpty(),
		      "a name too long was not said");
		other.set_name_text(QString());
		CHECK(other.join("FZI1:NONE"), "a device with no name could not join");
		settle(&other);
		CHECK(named_lines == QStringList("join"), "an empty name was set");
		named_lines.clear();
		fzn_pair_view hidden(named_node, nullptr);
		hidden.set_name_text("nobody");
		hidden.show_name_field(false);
		CHECK(hidden.join("FZI1:HIDDEN"), "a code was not handed over");
		settle(&hidden);
		CHECK(named_lines == QStringList("join"), "a field not shown named the device");
	}

	/* THE SCRIPTED NODE IS A PROGRAM'S OWN ASK, never said safe on other
	 * threads: every line of it was asked on the window's. */
	CHECK(off_window == 0, "a program's own ask was called off the window's thread");

	CHECK(0, "deliberate");
	failures--;
	/* AT A PHONE'S FONT SCALE 1.5, 412 px wide, nothing scrolls sideways. */
	{
		QStringList wide;
		const int width = fzn_test_width_at_scale(&v, 1.5, 412, &wide);

		CHECK(width <= 412, "at font scale 1.5 the view is wider than a 412 px phone");
		if (width > 412)
			fprintf(stderr, "  %d px; alone wider: %s\n", width, qPrintable(wide.join(QStringLiteral(", "))));
	}
	fzn_test_shot(&v, "pair_view");
	/* NO WIDER THAN A 320 px SCREEN at a finger's size (sec 2187). */
	{
		const fzn_test_touch touch;
		fzn_pair_view finger([](void *, const char *, char *, size_t) -> size_t { return 0; }, nullptr);
		CHECK(finger.minimumSizeHint().width() <= 320, "at a finger's size the view is wider than a 320 px screen");
	}
	if (failures) {
		fprintf(stderr, "gui pair_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui pair_view_test: all %d checks passed\n", checks);
	return 0;
}
