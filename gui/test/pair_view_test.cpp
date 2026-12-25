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
 */

#include "../camera_feed.h"
#include "../pair_view.h"
#include "shot.h"
#include "font_scale.h"
extern "C" {
#include "../../qr/qr.h"
}

#include <QApplication>
#include <QImage>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QThread>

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

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (!strcmp(line, "get identity")) {
		if (++asks == bad_ask)
			return (size_t)snprintf(reply, cap, "ok %s\n", HOST);
		if (joined_after-- > 0)
			return (size_t)snprintf(reply, cap, "ok %s %s\n", HOST, HOST);
		return (size_t)snprintf(reply, cap, "ok %s %s\n", HOST, USER);
	}
	/* REFUSED BY THE CODE'S HOST after this many looks, sec 2035: its words. */
	if (!strcmp(line, "get join")) {
		if (refused_after > 0 && --refused_after == 0)
			return (size_t)snprintf(reply, cap, "ok refused this device is already paired here: reset it first, "
			                                    "then join it with a new code\n");
		return (size_t)snprintf(reply, cap, "ok %s\n", refused_after > 0 ? "asking" : "idle");
	}
	snprintf(last, sizeof last, "%s", line);
	if (refuse_join && !strncmp(line, "add join ", 9))
		return (size_t)snprintf(reply, cap, "error that code has run out\n");
	return (size_t)snprintf(reply, cap, "ok\n");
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

	/* A TYPED CODE JOINS: handed over trimmed, not joined at the first look,
	 * joined at the second, and the keys handed on once. */
	joined_after = 2;
	CHECK(v.join("  FZI1:WXYZ  ") && !strcmp(last, "add join FZI1:WXYZ") && v.joining()
	              && v.status().contains("few minutes"),
	      "a typed code was not handed to the node, or not said so");
	CHECK(v.poll_join() == 0 && !told, "this host was read as joined while serving as before");
	CHECK(v.poll_join() == 1 && v.status() == "This device is one of your hosts now." && !v.joining(),
	      "the join was not seen once this host served under the user");
	CHECK(told == 1 && told_user == USER && told_host == HOST && v.user_key() == USER && v.host_key() == HOST,
	      "the keys served under were not handed on once joined");
	CHECK(v.poll_join() == 0 && told == 1, "a join already seen was looked at again, or told twice");

	/* A CODE OF THE WRONG SHAPE is said and nothing asked; one the node
	 * refuses is said in the node's words. */
	last[0] = '\0';
	CHECK(!v.join("ABCD") && !last[0] && v.status().contains("not a join code") && !v.joining(),
	      "a code of the wrong shape was handed over, or not said");
	refuse_join = 1;
	CHECK(!v.join("FZI1:OLDCODE") && !strcmp(last, "add join FZI1:OLDCODE")
	              && v.status() == "that code has run out" && !v.joining(),
	      "a code the node refused was not said in its words");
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
		CHECK(field && join && !strcmp(last, "add join FZI1:CLICKED") && !join->isEnabled(),
		      "Join did not hand the typed code over, or stayed on while asking");
		last[0] = '\0';
		if (field)
			Q_EMIT field->returnPressed();
		CHECK(!last[0], "Enter asked again while a join was already asking");
		CHECK(v.poll_join() == 0 && v.poll_join() == 1 && told == 2 && join && join->isEnabled(),
		      "the join by Join was not seen");
		joined_after = 2;
		if (field) {
			field->setText("FZI1:ENTERED");
			Q_EMIT field->returnPressed();
		}
		CHECK(field && !strcmp(last, "add join FZI1:ENTERED"), "Enter in the code's field did nothing");
		CHECK(v.poll_join() == 0 && v.poll_join() == 1, "the join by Enter was not seen");
	}

	/* JOINED BUT THE KEYS NOT READ YET -- the node starting again -- is
	 * still asking; the next look that reads them is the join. */
	joined_after = 2;
	/* THE FOURTH ASK: begin, a look, the look that sees it, then the keys. */
	bad_ask = asks + 4;
	told = 0;
	CHECK(v.join("FZI1:RESTARTS") && v.poll_join() == 0, "the join was seen at the first look");
	CHECK(v.poll_join() == 0 && v.joining() && !told, "a join was taken with its keys unread");
	CHECK(v.poll_join() == 1 && told == 1 && told_user == USER, "the join was not seen once its keys read");

	/* A WHILE, then the node's five minutes: asked whether the host can be
	 * reached, then given up and said so. */
	{
		int looks = 0;

		joined_after = 100000;
		CHECK(v.join("FZI1:FARAWAY"), "a code was not handed over");
		while (looks < 20 && v.poll_join() == 0)
			looks++;
		CHECK(looks == 20 && v.status().contains("Still asking") && v.joining(),
		      "a join asked about a while was not said to be still asking");
		while (looks < 400 && v.joining()) {
			(void)v.poll_join();
			looks++;
		}
		CHECK(looks == 300 && v.status().contains("did not answer") && !v.joining() && told == 1,
		      "a join was not given up after the node's five minutes, or not said");
		joined_after = 0;
	}

	/* REFUSED BY THE CODE'S HOST, sec 2035: said at once in its words, with what to do, and
	 * nothing more asked -- where it waited the node's five minutes for "did not answer". */
	joined_after = 100000;
	refused_after = 3;
	CHECK(v.join("FZI1:JOINEDBEFORE") && v.poll_join() == 0 && v.poll_join() == 0 && v.joining(),
	      "a join was given up before its host refused it");
	CHECK(v.poll_join() == 0 && !v.joining() && v.status().contains("would not let this device in")
	              && v.status().contains("reset it first"),
	      "a join its host refused was not said at once, in its words");
	CHECK(v.poll_join() == 0 && !v.joining(), "a join refused was looked at again");
	joined_after = 0;
	refused_after = 0;

#ifdef FZN_QR_DECODE_ON
	/* THE CAMERA'S PATH: a frame handed to the feed as the camera hands one,
	 * its code joined with; the frames after it, the same code, take
	 * nothing while the join asks. */
	CHECK(v.can_scan(), "a build with quirc said it cannot scan");
	joined_after = 2;
	last[0] = '\0';
	v.camera()->frame(drawn("FZI1:CAMERACODE234", 4));
	CHECK(!strcmp(last, "add join FZI1:CAMERACODE234") && v.joining() && !v.camera_running(),
	      "a code the camera read was not joined with");
	last[0] = '\0';
	QThread::msleep(150);
	v.camera()->frame(drawn("FZI1:ANOTHERCODE", 4));
	CHECK(!last[0], "a second code was taken while a join was under way");
	CHECK(v.poll_join() == 0 && v.poll_join() == 1, "the camera's join was not seen");
	CHECK(!v.scan_frame(drawn("HELLO", 4)) && v.status().contains("not a join code"),
	      "another kind of code was not said to be no join code");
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
	if (failures) {
		fprintf(stderr, "gui pair_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui pair_view_test: all %d checks passed\n", checks);
	return 0;
}
