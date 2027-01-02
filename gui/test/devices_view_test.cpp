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
#include "../pair_view.h"
#include "shot.h"
#include "font_scale.h"
extern "C" {
#include "../../net/own_address.h"
#include "../../qr/qr.h"
}

#include <QPushButton>
#include <QLineEdit>
#include <QListWidget>
#include <QApplication>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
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
/* THE CODES NOBODY HAS USED, sec 1897. */
static int open_rows, for_asked, refuse_for;
/* THE CODE ON THE PAGE as the node lists it: 0 not at all, 1 open, 2 a device
 * waits with it. */
static int shown_state;
/* No address to invite to yet, and what it was set to; and a second device of this user's (sec 2208). */
static int no_address, second_device, invites_made;
/* The address set is one this machine has not: it moved (sec 2208). */
static int address_left;
static char address_set[160];

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (silent)
		return 0;
	/* HOW THE JOIN STANDS, by its code, looked at beside whom this host serves as (sec 2035). */
	if (!strncmp(line, "get join", 8))
		return (size_t)snprintf(reply, cap, "ok asking\n");
	if (address_left && !strncmp(line, "get setting ", 12) && strstr(line, "net/address"))
		return (size_t)snprintf(reply, cap, "ok %s10.255.255.254%%204000\n", strstr(line, " here ") ? "host root " : "root ");
	if (no_address && (!strcmp(line, "add invite delegable") || !strcmp(line, "add offer 300")))
		return (size_t)snprintf(reply, cap, "error this host has no net/address to invite to\n");
	if (!strcmp(line, "get address"))
		return (size_t)snprintf(reply, cap, "ok 1 1 0123456789abcdef,203.0.113.5,4000,1700000000\n");
	if (!strcmp(line, "get schema net/address"))
		return (size_t)snprintf(reply, cap, "ok net/address,address,host,0,253,-,-,advertised,where\n");
	if (!strncmp(line, "set setting ", 12) && strstr(line, "net/address")) {
		snprintf(address_set, sizeof address_set, "%s", line);
		no_address = address_left = 0;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "list sibling 0"))
		return second_device ? (size_t)snprintf(reply, cap, "ok 2 0 " DEV1 ",-,paired,-,desk " DEV2 ",-,paired,-,%s\n",
		                                        second_device == 1 ? "-" : "phone")
		                     : (size_t)snprintf(reply, cap, "ok 1 0 " DEV1 ",-,paired,-,desk\n");
	if (!strcmp(line, "add invite delegable"))
		invites_made++;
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
		return hosts_found == 2 ? (size_t)snprintf(reply, cap,
		                                           "ok 2 somebody,bb00000000000002,FZI1:THEIRS the%%20root,aa00000000000001,FZI1:FOUNDCODE\n")
		       : hosts_found ? (size_t)snprintf(reply, cap, "ok 1 the%%20root,aa00000000000001,FZI1:FOUNDCODE\n")
		                   : (size_t)snprintf(reply, cap, "ok 0\n");
	if (!strncmp(line, "list invite open ", 17)) {
		if (!open_rows && shown_state)
			return (size_t)snprintf(reply, cap, shown_state == 1 ? "ok 1 00000000000000dd,1800000000,open,-,-,-\n"
			                                                     : "ok 1 00000000000000dd,1800000000,waits,-,-," DEV1 "\n");
		if (!open_rows)
			return (size_t)snprintf(reply, cap, "ok 0\n");
		/* A PAGE OF TWO, then the third. */
		return !strcmp(line + 17, "0")
		               ? (size_t)snprintf(reply, cap, "ok 3 00000000000000aa,1800000000,open,kept,box,- "
		                                              "00000000000000bb,1800000000,waits,-,-," DEV1 "\n")
		               : (size_t)snprintf(reply, cap, "ok 3 00000000000000cc,1800000000,granted,kept,nas," DEV2 "\n");
	}
	if (!strncmp(line, "add invite delegable kept for ", 30)) {
		for_asked++;
		return refuse_for ? (size_t)snprintf(reply, cap, "error this host has no net/address to invite to\n")
		                  : (size_t)snprintf(reply, cap, "ok FZI1:FOR%s%d\n", line + 30, for_asked);
	}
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

/* WHAT THE JOINING HALF ASKED OFF THE WINDOW'S THREAD LANDS (sec 2042). */
static void settle(fzn_devices_view *v)
{
	QElapsedTimer t;

	t.start();
	while (v->pair()->busy() && t.elapsed() < 5000)
		QCoreApplication::processEvents(QEventLoop::AllEvents | QEventLoop::WaitForMoreEvents);
	QCoreApplication::processEvents();
}

/* A LOOK, landed: 1 where it saw the join, 0 still asking. */
static int looked(fzn_devices_view *v)
{
	if (!v->poll_join() && v->pair()->busy()) {
		settle(v);
		(void)v->poll_join();
	}
	settle(v);
	return !v->pair()->joining() && v->pair()->status() == "This device is one of your hosts now.";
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
	CHECK(v.join("  FZI1:WXYZ  "), "the code was not handed over");
	settle(&v);
	CHECK(!strcmp(last, "add join FZI1:WXYZ") && v.pair()->status().contains("few minutes"),
	      "the code was not handed to the node");
	CHECK(looked(&v) == 0, "this host was read as joined while serving as before");
	CHECK(looked(&v) == 1, "the join was not seen once this host served under the user");
	CHECK(!v.poll_join(), "a join already seen was looked at again");
	last[0] = '\0';
	CHECK(!v.join("ABCD") && !last[0] && v.pair()->status().contains("not a join code"),
	      "a code of the wrong shape was handed over");
	/* ENTER IN THE CODE'S FIELD joins as Join does (fuzzypickles' walk). */
	{
		QLineEdit *field = nullptr;

		for (QLineEdit *l : v.findChildren<QLineEdit *>())
			if (l->accessibleName() == "A code from another of your hosts")
				field = l;
		joined_after = 2;
		last[0] = '\0';
		if (field) {
			field->setText("FZI1:ENTERED");
			Q_EMIT field->returnPressed();
		}
		settle(&v);
		CHECK(field && !strcmp(last, "add join FZI1:ENTERED") && v.pair()->status().contains("few minutes"),
		      "Enter in the code's field did nothing");
		last[0] = '\0';
		if (field)
			Q_EMIT field->returnPressed();
		settle(&v);
		CHECK(!last[0], "Enter asked again while a join was already asking");
		CHECK(looked(&v) == 0 && looked(&v) == 1, "the join by Enter was not seen");
	}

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
	CHECK(v.join_found(0), "the host found was not joined");
	settle(&v);
	CHECK(!strcmp(last, "add join FZI1:FOUNDCODE"), "the host found was not joined by its code");
	CHECK(looked(&v) == 0 && looked(&v) == 1, "the join of a host found was not seen");
	last[0] = '\0';
	CHECK(!v.join_found(1) && !last[0], "a row nobody found was joined");
	/* OF TWO FOUND NONE IS CHOSEN, sec 2199: the first was, a stranger's here. */
	{
		QPushButton *ask = nullptr;
		QListWidget *rows = nullptr;

		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Ask to join the host chosen")
				ask = b;
		for (QListWidget *l : v.findChildren<QListWidget *>())
			if (l->accessibleName() == "Hosts found on this network")
				rows = l;
		CHECK(ask && ask->isEnabled(), "one host found alone was not ready to be asked");
		hosts_found = 2;
		last[0] = '\0';
		CHECK(v.show_found() == 2 && ask && rows && !ask->isEnabled() && rows->currentRow() < 0, "of two hosts found, one was chosen unasked");
		if (rows && ask) {
			rows->setCurrentRow(1);
			CHECK(ask->isEnabled(), "a host chosen could not be asked");
		}
		hosts_found = 1;
	}

	/* SCANNED, sec 1158: the code read from a picture and joined with; the
	 * frames after it, the same code again, take nothing while the join is
	 * under way; another kind of code is said to be one; a frame of no code
	 * says nothing, as a camera's most frames are. */
#ifdef FZN_QR_DECODE_ON
	CHECK(v.can_scan(), "a build with quirc said it cannot scan");
	joined_after = 2;
	last[0] = '\0';
	CHECK(v.scan_frame(drawn("FZI1:SCANNEDCODE234", 4)), "a scanned code was not handed over");
	settle(&v);
	CHECK(!strcmp(last, "add join FZI1:SCANNEDCODE234"), "a scanned code was not handed to the node");
	last[0] = '\0';
	CHECK(!v.scan_frame(drawn("FZI1:ANOTHERCODE", 4)) && !last[0],
	      "a second code was taken while a join was under way");
	CHECK(looked(&v) == 0 && looked(&v) == 1, "the scanned join was not seen");
	CHECK(!v.scan_frame(drawn("HELLO", 4)) && !last[0] && v.pair()->status().contains("not a join code"),
	      "another kind of code was handed over, or not said to be one");
	{
		QImage blank(240, 240, QImage::Format_RGB32);
		QString before = v.pair()->status();

		blank.fill(Qt::white);
		CHECK(!v.scan_frame(blank) && !last[0] && v.pair()->status() == before,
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
		CHECK(v.scan_file(with), "the code in a picture file was not handed over");
		settle(&v);
		CHECK(!strcmp(last, "add join FZI1:FROMAFILE"), "the code in a picture file was not joined with");
		CHECK(looked(&v) == 0 && looked(&v) == 1, "the file's join was not seen");
		last[0] = '\0';
		CHECK(!v.scan_file(without) && !last[0] && v.pair()->status() == "No code was found in that picture.",
		      "a picture with no code was not said to have none");
		/* ONE SOMEBODY SENT, sec 2196: another kind than a picture sent is,
		 * whatever it is called, goes to none of the readers. */
		CHECK(room.save(without, "PPM") && !v.scan_file(without) && v.pair()->status().contains("not a picture"),
		      "a file of a kind nobody sends was read for its code");
		CHECK(!v.scan_file(dir.filePath("absent.png")) && v.pair()->status().contains("not a picture"),
		      "a missing file was not said to be no picture");
	}
#else
	CHECK(!v.can_scan() && !v.scan_frame(drawn("FZI1:SCANNEDCODE234", 4))
	              && v.pair()->status().contains("cannot read a code"),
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

	/* A CODE ON THE PAGE THAT IS NO LONGER GOOD goes, text and QR, and the line says
	 * why: used by a device that asks with it, or gone from the node's list
	 * (fuzzypickles' walk). */
	{
		CHECK(v.invite() && v.code_drawn(), "no code was made");
		shown_state = 1;
		CHECK(v.invite() && v.code_drawn() && v.refresh() && v.code_drawn() && !v.code().isEmpty(),
		      "a code nobody has used was taken off the page");
		shown_state = 2;
		CHECK(v.refresh() && !v.code_drawn() && v.code().isEmpty() && v.status().contains("has been used"),
		      "a code a device asked with stayed on the page as if good");
		CHECK(v.refresh() && v.status().contains("has been used"), "the word that a code was used lasted one poll");
		shown_state = 0;
		CHECK(v.refresh(), "the node did not answer");
		shown_state = 1;
		CHECK(v.invite() && v.code_drawn(), "no code was made");
		shown_state = 0;
		CHECK(v.refresh() && !v.code_drawn() && v.status().contains("lets nobody in now"),
		      "a code gone from the node's list stayed on the page as if good");
		/* THE DEVICE JOINED WITH IT, sec 2208: said, by its name where it has one. */
		for (second_device = 0; second_device < 2;) {
			const int next = second_device + 1;

			second_device = 0;
			shown_state = 1;
			CHECK(v.invite() && v.code_drawn(), "no code was made");
			shown_state = 0;
			second_device = next;
			CHECK(v.refresh() && !v.code_drawn()
			              && v.status().startsWith(next == 1 ? "A new device, key " + QString::fromLatin1(DEV2).left(16) + ", has joined"
			                                                 : QStringLiteral("phone has joined")),
			      "that a device joined was not said to who made its code");
		}
		second_device = 0;
	}
	/* NO ADDRESS ON THE FIRST DAY, sec 2208: one offered where the code was refused, and
	 * the code made once it is chosen; and the same where the device was to be found. */
	{
		QPushButton *use = nullptr;

		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->accessibleName() == "Use this address")
				use = b;
		CHECK(use && !use->isVisibleTo(&v), "an address is asked for with nothing to need one");
		no_address = 1;
		invites_made = 0;
		CHECK(!v.invite() && use->isVisibleTo(&v) && v.addresses().value(0) == "203.0.113.5:4000"
		              && v.status().startsWith("The code tells the new device where this one is reached."),
		      "a code refused for want of an address offered none");
		CHECK(!v.use_address("nowhere") && no_address && v.status().contains("HOST:PORT") && use->isVisibleTo(&v),
		      "an address typed without a port was taken");
		use->click();
		CHECK(!no_address && strstr(address_set, "203.0.113.5 4000") && invites_made == 1 && v.code_drawn()
		              && !use->isVisibleTo(&v) && v.status() == "Give this code to the new device within ten minutes.",
		      "the address chosen, the code was not made");
		no_address = 1;
		CHECK(!v.offer() && use->isVisibleTo(&v), "being found, refused for want of an address, offered none");
		use->click();
		CHECK(invites_made == 1 && v.status().startsWith("For five minutes, a device on this network"),
		      "the address chosen, this device cannot be found");
		(void)v.end_offer();
		/* AND ONE THIS DEVICE HAS LEFT: the code is made and says so, and is made again
		 * once the right one is chosen. Not on a machine with no network, which cannot tell. */
		fzn_iface_addr_t here[4];
		if (fzn_local_ipv4_addresses(here, 4)) {
			address_left = 1;
			CHECK(v.invite() && v.code_drawn() && use->isVisibleTo(&v)
			              && v.status().startsWith("Give this code to the new device within ten minutes. It says this device is "
			                                       "reached at 10.255.255.254:4000, which is no address of it now."),
			      "a code was made with an address this device has left, and nothing said so");
			use->click();
			CHECK(!address_left && invites_made == 3 && !use->isVisibleTo(&v)
			              && v.status() == "Give this code to the new device within ten minutes.",
			      "the right address chosen, the code was not made again");
		}
	}

	/* THE CODES NOBODY HAS USED, sec 1897: the one that waits is in the other list,
	 * and one is ended by its own name. */
	{
		QListWidget *list = nullptr;

		for (QListWidget *l : v.findChildren<QListWidget *>())
			if (l->accessibleName() == "Codes nobody has used yet")
				list = l;
		CHECK(list && !list->isVisibleTo(&v), "an empty list of codes is shown");
		open_rows = 1;
		CHECK(v.refresh() && v.open_invites().size() == 2 && v.open_invites()[0].startsWith("for box, until ")
		              && v.open_invites()[1].startsWith("for nas: let in, not come yet") && list->isVisibleTo(&v),
		      "the codes nobody has used were not listed, or one that waits is among them");
		last[0] = '\0';
		CHECK(v.end_invite(1) && !strcmp(last, "remove invite 00000000000000cc")
		              && v.status() == "That code lets nobody in now.",
		      "the code chosen was not ended by its own name");
		last[0] = '\0';
		CHECK(!v.end_invite(2) && !last[0], "a code not there was ended");
		open_rows = 0;
	}

#if QT_CONFIG(process)
	/* OVER SSH, sec 1897, ssh a script: it answers as a machine called `box` would. */
	{
		QTemporaryDir bin;
		const QByteArray path = qgetenv("PATH");
		auto ssh = [&](const char *body) {
			QFile f(bin.filePath("ssh"));

			f.remove();
			if (f.open(QIODevice::WriteOnly)) {
				f.write("#!/bin/sh\nfor a; do last=$a; done\n");
				f.write(body);
			}
			f.close();
			f.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
		};
		auto run = [&](const QString &at, const QString &users) {
			const bool began = v.deploy(at, users);
			QElapsedTimer t;

			t.start();
			while (v.deploying() && t.elapsed() < 20000)
				QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
			return began && !v.deploying();
		};

		qputenv("PATH", bin.path().toLocal8Bit() + ":" + path);
		ssh("case \"$last\" in\n"
		    "*'-u locked'*) exit 1 ;;\n"
		    "*'-u other'*) echo there /home/other/x ;;\n"
		    "*'cat >'*) cat >> \"$0.in\"; echo placed /d ;;\n"
		    "*) echo free box /d ;;\nesac\n");
		CHECK(v.can_deploy(), "with an ssh to run, it is not offered");
		for_asked = 0;
		CHECK(run("me@box", "root, locked,other")
		              && v.deployed()
		                         == QStringList({ "me@box: the code is there.", "root: the code is there.",
		                                          "locked: left alone, as becoming them there asks for a password.",
		                                          "other: left alone, as fuzznet keeps something there already "
		                                          "(/home/other/x)." }),
		      "what became of each user there was not said");
		QFile in(bin.filePath("ssh.in"));
		CHECK(for_asked == 2 && in.open(QIODevice::ReadOnly) && in.readAll() == "FZI1:FORbox1\nFZI1:FORbox2\n",
		      "not each of the two was left a code of its own, made for that machine");
		for_asked = 0;
		CHECK(!v.deploy("-oProxyCommand=x", "") && !v.deploy("me@box", "a;b") && !v.deploying() && !for_asked,
		      "words ssh or a shell would take for more than a name were run");

		/* NOT LEFT THERE: ended, and nobody after it tried. */
		ssh("case \"$last\" in *'cat >'*) exit 1 ;; *) echo free box /d ;; esac\n");
		last[0] = '\0';
		CHECK(run("box", "root") && v.deployed() == QStringList({ "box: the code could not be left there, and is ended." })
		              && !strcmp(last, "remove invite FZI1:FORbox1"),
		      "a code that never got there stays open");
		refuse_for = 1;
		CHECK(run("box", "root")
		              && v.deployed()
		                         == QStringList({ "box: this host made no code: this host has no net/address to invite to" }),
		      "why this host made no code was not said");
		refuse_for = 0;
		ssh("exit 255\n");
		CHECK(run("box", "root") && v.deployed().size() == 1 && v.deployed()[0].contains("did not get there"),
		      "a machine ssh cannot reach was not said so, or was asked again for the next user");

		/* STOPPED while it hangs, with the code made: ended too. */
		ssh("case \"$last\" in *'cat >'*) touch \"$0.hangs\"; exec sleep 30 ;; *) echo free box /d ;; esac\n");
		for_asked = 0;
		last[0] = '\0';
		QElapsedTimer t;
		t.start();
		CHECK(v.deploy("box", QString()), "it did not begin");
		while (!QFile::exists(bin.filePath("ssh.hangs")) && t.elapsed() < 10000)
			QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
		v.stop_deploy();
		CHECK(!v.deploying() && !strcmp(last, "remove invite FZI1:FORbox1") && t.elapsed() < 15000
		              && v.deployed() == QStringList({ "Stopped." }),
		      "stopped, it ran on or left a code open");
		qputenv("PATH", path);
	}
#endif

	silent = 1;
	CHECK(!v.refresh() && v.status() == "The node did not answer.", "a silent node was not said so");

	CHECK(0, "deliberate");
	failures--;
	/* UNFOLDED, with codes listed, as compact as the rest. */
	silent = 0;
	open_rows = 1;
	v.refresh();
	for (QPushButton *b : v.findChildren<QPushButton *>())
		if (b->isCheckable())
			b->setChecked(true);
	/* AT A PHONE'S FONT SCALE 1.5, 412 px wide, nothing scrolls sideways
	 * (fuzzypickles' walk). */
	{
		QStringList wide;
		const int width = fzn_test_width_at_scale(&v, 1.5, 412, &wide);

		CHECK(width <= 412, "at font scale 1.5 the view is wider than a 412 px phone");
		if (width > 412)
			fprintf(stderr, "  %d px; alone wider: %s\n", width, qPrintable(wide.join(QStringLiteral(", "))));
	}
	fzn_test_shot(&v, "devices_view");
	CHECK(fzn_test_past_phone(&v).isEmpty(), qPrintable("adding a device is wider than a phone with large letters: " + fzn_test_past_phone(&v)));
	if (failures) {
		fprintf(stderr, "gui devices_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui devices_view_test: all %d checks passed\n", checks);
	return 0;
}
