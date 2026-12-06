/*
 * devices_view_test -- adding a device on a widget, sec 1122, against a
 * scripted node behind the ask callback: a code made and drawn as a QR, the
 * confirm switch read and set (and put back when the node refuses), the
 * devices waiting listed by key, one let in and one turned away by their
 * full keys, and a node that does not answer. And a code scanned from a
 * picture, sec 1158: one this tree's encoder drew, read and joined with;
 * and the camera's frames thinned and shrunk before they are scanned, sec
 * 1158, without opening a camera, which a test machine may or may not have.
 */

#include "../camera_feed.h"
#include "../devices_view.h"
#include "shot.h"
extern "C" {
#include "../../qr/qr.h"
}

#include <QPushButton>
#include <QListWidget>
#include <QApplication>
#include <QImage>
#include <QTemporaryDir>
#ifdef FZN_CAMERA_ON
#include <QVideoFrame>
#include <QVideoFrameFormat>
#endif

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                      \
	do {                                                                                   \
		checks++;                                                                      \
		if (!(cond)) {                                                                 \
			failures++;                                                            \
			fprintf(stderr, "  FAIL devices_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                              \
	} while (0)

#define DEV1 "d1d1000000000000000000000000000000000000000000000000000000000001"
#define DEV2 "d2d2000000000000000000000000000000000000000000000000000000000002"
/* NOBODY WAITING TO JOIN, sec 1705. */
static int none_waiting;

static int silent, confirm_on = 1, refuse_set, joined_after, hosts_found, long_code;
static char last[200];

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (silent)
		return 0;
	if (!strcmp(line, "add invite delegable") && long_code) {
		/* A REAL CODE'S LENGTH: some 150 characters, no space. */
		char code[160];

		memset(code, 'A', sizeof(code) - 1u);
		code[sizeof(code) - 1u] = '\0';
		return (size_t)snprintf(reply, cap, "ok FZI1:%s\n", code);
	}
	if (!strcmp(line, "add invite delegable"))
		return (size_t)snprintf(reply, cap, "ok FZI1:ABCDEFGHIJKLMNOP2345\n");
	/* THE SWITCH, a host setting read as every setting is (sec 1306). */
	if (!strcmp(line, "get schema invite/confirm"))
		return (size_t)snprintf(reply, cap, "ok invite/confirm,flag,host,0,0,off,,safe-higher,x\n");
	if (!strcmp(line, "get setting here invite/confirm"))
		return (size_t)snprintf(reply, cap, "ok host 0 %s\n", confirm_on ? "on" : "off");
	/* THIS HOST SERVES AS ITSELF, until the join has been looked at twice. */
	if (!strcmp(line, "get identity"))
		return (size_t)snprintf(reply, cap, "ok %s %s\n", DEV1, joined_after-- > 0 ? DEV1 : DEV2);
	/* JOIN BY REQUEST, sec 1288. */
	if (!strcmp(line, "add offer 300"))
		return (size_t)snprintf(reply, cap, "ok 6290 300\n");
	if (!strcmp(line, "remove offer")) {
		snprintf(last, sizeof last, "%s", line);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "fetch offer"))
		return (size_t)snprintf(reply, cap, "ok 255.255.255.255 6290\n");
	if (!strcmp(line, "list offer"))
		return hosts_found ? (size_t)snprintf(reply, cap, "ok 1 the%%20root,aa00000000000001,FZI1:FOUNDCODE\n")
		                   : (size_t)snprintf(reply, cap, "ok 0\n");
	if (!strcmp(line, "list invite"))
		return none_waiting ? (size_t)snprintf(reply, cap, "ok 0\n")
		                    : (size_t)snprintf(reply, cap, "ok 2 %s %s\n", DEV1, DEV2);
	snprintf(last, sizeof last, "%s", line);
	if (refuse_set && !strncmp(line, "set setting host invite/confirm", 31))
		return (size_t)snprintf(reply, cap, "denied only an admin may change that\n");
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

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_devices_view v(node, nullptr);

	CHECK(v.refresh() && v.confirm()
	              && v.waiting() == QStringList({ "d1d1000000000000", "d2d2000000000000" }),
	      "the switch or the waiting devices were not read");

	/* NOBODY WAITING: said in a line, no empty list with greyed answers
	 * (sec 1705); someone waiting brings them back. */
	{
		QListWidget *list = nullptr;
		QPushButton *let_in = nullptr;
		for (QListWidget *l : v.findChildren<QListWidget *>())
			if (l->accessibleName() == "Devices waiting to join")
				list = l;
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Let in")
				let_in = b;
		none_waiting = 1;
		CHECK(v.refresh() && v.status() == "No device is waiting to join." && list && let_in
		              && !list->isVisibleTo(&v) && !let_in->isVisibleTo(&v),
		      "with nobody waiting an empty list and its answers still showed");
		none_waiting = 0;
		CHECK(v.refresh() && list && list->isVisibleTo(&v) && let_in && let_in->isVisibleTo(&v),
		      "a device waiting did not bring the list and its answers back");
	}

	/* A CODE, as text and as a QR. */
	CHECK(!v.code_drawn(), "a QR was drawn before any code was made");
	CHECK(v.invite() && v.code() == "FZI1:ABCDEFGHIJKLMNOP2345" && v.code_drawn()
	              && v.status().contains("ten minutes"),
	      "the code was not shown, drawn, or said to expire");

	/* A CODE OF A REAL CODE'S LENGTH STAYS INSIDE A PHONE'S WIDTH, sec
	 * 1409: a label could not break 150 characters with no space, so the
	 * page scrolled sideways (fuzzypickles, inbox 20261123T1250Z). */
	long_code = 1;
	CHECK(v.invite() && v.code().size() == 164 && v.minimumSizeHint().width() <= 320,
	      "a long code widened the view past 320 px, or was not shown whole");
	long_code = 0;

	/* THE SWITCH: set off, and put back when the node refuses. */
	CHECK(v.set_confirm(false) && !strcmp(last, "set setting host invite/confirm off") && !v.confirm(),
	      "confirming was not turned off");
	refuse_set = 1;
	CHECK(!v.set_confirm(true) && !v.confirm() && v.status() == "only an admin may change that",
	      "a refused switch was left showing on, or the node's words were lost");
	refuse_set = 0;

	/* WAITING DEVICES, answered by their full keys. */
	v.select_waiting(1);
	CHECK(v.answer(true) && !strcmp(last, "grant invite " DEV2) && v.status() == "d2d2000000000000 is let in.",
	      "the second device was not let in by its own key");
	v.select_waiting(0);
	CHECK(v.answer(false) && !strcmp(last, "remove invite " DEV1),
	      "the first device was not turned away by its own key");
	v.select_waiting(-1);
	last[0] = '\0';
	CHECK(!v.answer(true) && !last[0], "an answer was sent with no device chosen");

	/* JOINING: the code handed over, not joined at the first look, joined at
	 * the second; a code of the wrong shape asks nothing (sec 1123). */
	joined_after = 2;
	CHECK(v.join("  FZI1:WXYZ  ") && !strcmp(last, "add join FZI1:WXYZ")
	              && v.status().contains("few minutes"),
	      "the code was not handed to the node");
	CHECK(v.poll_join() == 0, "this host was read as joined while serving as before");
	CHECK(v.poll_join() == 1 && v.status() == "This device is one of your hosts now.",
	      "the join was not seen once this host served under the user");
	CHECK(v.poll_join() == 0, "a join already seen was looked at again");
	last[0] = '\0';
	CHECK(!v.join("ABCD") && !last[0] && v.status().contains("not a join code"),
	      "a code of the wrong shape was handed over");

	/* JOIN BY REQUEST, sec 1288: an offer opened for five minutes; a look
	 * that finds nothing says how to make a host findable; one that finds
	 * R lists it by name and key, and joins by the code it gave. */
	CHECK(v.offer() && v.status().contains("five minutes"), "an offer was not opened, or not said so");
	/* ENDED EARLY, sec 1486: asked of the node, and said. */
	last[0] = '\0';
	CHECK(v.end_offer() && !strcmp(last, "remove offer")
	              && v.status() == "No device on this network finds this host now.",
	      "an offer was not ended when asked, or not said so");
	CHECK(v.look() && v.show_found() == 0 && v.found().isEmpty() && v.status().contains("look again"),
	      "a look that found nothing was not said so");
	hosts_found = 1;
	joined_after = 2;
	CHECK(v.look() && v.show_found() == 1 && v.found() == QStringList{ "the root -- key aa00000000000001" },
	      "the host found was not listed by its name and key");
	CHECK(v.join_found(0) && !strcmp(last, "add join FZI1:FOUNDCODE"), "the host found was not joined by its code");
	CHECK(v.poll_join() == 0 && v.poll_join() == 1, "the join of a host found was not seen");
	last[0] = '\0';
	CHECK(!v.join_found(1) && !last[0], "a row nobody found was joined");

	/* SCANNED, sec 1158: the code read from a picture and joined with; the
	 * frames after it, the same code again, take nothing while the join is
	 * under way; another kind of code is said to be one; a frame of no code
	 * says nothing, as a camera's most frames are. */
#ifdef FZN_QR_DECODE_ON
	CHECK(v.can_scan(), "a build with quirc said it cannot scan");
	joined_after = 2;
	last[0] = '\0';
	CHECK(v.scan_frame(drawn("FZI1:SCANNEDCODE234", 4)) && !strcmp(last, "add join FZI1:SCANNEDCODE234"),
	      "a scanned code was not handed to the node");
	last[0] = '\0';
	CHECK(!v.scan_frame(drawn("FZI1:ANOTHERCODE", 4)) && !last[0],
	      "a second code was taken while a join was under way");
	CHECK(v.poll_join() == 0 && v.poll_join() == 1, "the scanned join was not seen");
	CHECK(!v.scan_frame(drawn("HELLO", 4)) && !last[0] && v.status().contains("not a join code"),
	      "another kind of code was handed over, or not said to be one");
	{
		QImage blank(240, 240, QImage::Format_RGB32);
		QString before = v.status();

		blank.fill(Qt::white);
		CHECK(!v.scan_frame(blank) && !last[0] && v.status() == before,
		      "a frame with no code said something");
	}
	{
		QTemporaryDir dir;
		QString with = dir.filePath("code.png"), without = dir.filePath("room.png");
		QImage room(240, 240, QImage::Format_RGB32);

		room.fill(Qt::gray);
		CHECK(dir.isValid() && drawn("FZI1:FROMAFILE", 3).save(with) && room.save(without),
		      "the pictures were not written");
		joined_after = 2;
		CHECK(v.scan_file(with) && !strcmp(last, "add join FZI1:FROMAFILE"),
		      "the code in a picture file was not joined with");
		CHECK(v.poll_join() == 0 && v.poll_join() == 1, "the file's join was not seen");
		last[0] = '\0';
		CHECK(!v.scan_file(without) && !last[0] && v.status() == "No code was found in that picture.",
		      "a picture with no code was not said to have none");
		CHECK(!v.scan_file(dir.filePath("absent.png")) && v.status().contains("not a picture"),
		      "a missing file was not said to be no picture");
	}
#else
	CHECK(!v.can_scan() && !v.scan_frame(drawn("FZI1:SCANNEDCODE234", 4))
	              && v.status().contains("cannot read a code"),
	      "a build without quirc did not say it cannot scan");
#endif

	/* THE CAMERA'S FRAMES, sec 1158: the first handed on, shrunk to 960
	 * wide; the next, a moment later, left for the scanner to catch up. */
	{
		int handed = 0, width = 0;
		fzn_camera_feed feed(nullptr, [&](const QImage &f) {
			handed++;
			width = f.width();
		});
		QImage wide(1920, 1080, QImage::Format_RGB32);

		wide.fill(Qt::white);
		feed.frame(wide);
		feed.frame(wide);
		CHECK(handed == 1 && width == 960 && !feed.running(),
		      "a camera's frames were not thinned to one, or not shrunk");
	}

#ifdef FZN_CAMERA_ON
	/* A PHONE CAMERA'S FRAME AS A PICTURE, sec 1409: its luma plane copied
	 * when grey is enough, never converted; in colour otherwise. */
	{
		QVideoFrame f(QVideoFrameFormat(QSize(4, 2), QVideoFrameFormat::Format_NV12));
		int i;

		if (f.map(QVideoFrame::WriteOnly)) {
			for (i = 0; i < 2; i++)
				memcpy(f.bits(0) + i * f.bytesPerLine(0), i ? "\x40\x50\x60\x70" : "\x00\x10\x20\x30", 4);
			memset(f.bits(1), 0x80, (size_t)f.mappedBytes(1));
			f.unmap();
		}
		const QImage gray = fzn_camera_feed::picture(f, true);
		const QImage colour = fzn_camera_feed::picture(f, false);

		CHECK(gray.format() == QImage::Format_Grayscale8 && gray.width() == 4 && gray.height() == 2
		              && gray.constScanLine(0)[1] == 0x10 && gray.constScanLine(1)[3] == 0x70,
		      "a frame's luma plane was not handed on as it lay");
		CHECK(!colour.isNull() && colour.format() != QImage::Format_Grayscale8,
		      "a frame wanted in colour was handed on grey");
	}
#endif

	silent = 1;
	CHECK(!v.refresh() && v.status() == "The node did not answer.", "a silent node was not said so");

	CHECK(0, "deliberate");
	failures--;
	fzn_test_shot(&v, "devices_view");
	if (failures) {
		fprintf(stderr, "gui devices_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui devices_view_test: all %d checks passed\n", checks);
	return 0;
}
