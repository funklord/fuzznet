/*
 * A PICTURE CHANGED BEFORE IT IS SENT, sec 2302: that what was cut off or covered is in no byte
 * of the new file, by any of the ways a picture carries more than it shows; that it is the part
 * that was chosen, whichever way the camera was held; and the page by hand and by keys.
 */
#include "../picture_edit.h"
#include "shot.h"

#include <QApplication>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QTemporaryDir>
#include <QTimer>

#include <cstdio>

static int checks, failures;
#define CHECK(ok, what)                                                                          \
	do {                                                                                     \
		checks++;                                                                        \
		if (!(ok)) {                                                                     \
			failures++;                                                              \
			fprintf(stderr, "  FAIL picture_edit_test.cpp:%d: %s\n", __LINE__, what);     \
		}                                                                                \
	} while (0)

/* NO TWO PIXELS NEAR EACH OTHER ALIKE, and none of them black. */
static QImage picture(int w, int h)
{
	QImage i(w, h, QImage::Format_RGB32);

	for (int y = 0; y < h; y++)
		for (int x = 0; x < w; x++)
			i.setPixel(x, y, qRgb(40 + x % 200, 40 + y % 200, 40 + (x / 200 + y / 200 * 7) % 200));
	return i;
}

/* SMOOTH, which a JPEG keeps nearly as it was. */
static QImage photograph(int w, int h)
{
	QImage i(w, h, QImage::Format_RGB32);

	for (int y = 0; y < h; y++)
		for (int x = 0; x < w; x++)
			i.setPixel(x, y, qRgb(60 + x * 180 / w, 60 + y * 180 / h, 90));
	return i;
}

/* A JPEG WITH `way` TO BE STOOD UP, said as a camera says it: EXIF with its one field. */
static QByteArray as_file(const QImage &img, const char *format, int way = 0)
{
	QByteArray out;
	QBuffer buf(&out);
	QImageWriter writer(&buf, format);

	buf.open(QIODevice::WriteOnly);
	writer.setQuality(!strcmp(format, "jpeg") ? 100 : -1);
	writer.write(img);
	if (way) {
		static const char exif[] = { 1, 2, 4, 3, 6, 7, 5, 8 }; /* by Qt's three bits */

		out.insert(2, QByteArray::fromHex("ffe10022") + QByteArray("Exif\0\0MM\0*\0\0\0\x08\0\x01\x01\x12\0\x03\0\0\0\x01\0", 25) + exif[way]
		                      + QByteArray(6, '\0'));
	}
	return out;
}

/* THE SEGMENTS OF A JPEG BEFORE ITS PICTURE, or the chunks of a PNG, that are neither needed to
 * draw it nor say how large a pixel is. */
static QByteArray beside(const QByteArray &b)
{
	QByteArray out;

	if (b.startsWith("\xff\xd8")) {
		for (qsizetype at = 2; at + 4 <= b.size();) {
			const int code = (uchar)b[at + 1];

			if ((code >= 0xe1 && code <= 0xef) || code == 0xfe)
				out += QByteArray::number(code, 16) + ' ';
			if (code == 0xda)
				break;
			at += 2 + ((uchar)b[at + 2] << 8 | (uchar)b[at + 3]);
		}
		return out;
	}
	for (qsizetype at = 8; at + 12 <= b.size();) {
		const QByteArray name = b.mid(at + 4, 4);

		if (name != "IHDR" && name != "IDAT" && name != "IEND" && name != "pHYs")
			out += name + ' ';
		at += 12 + ((qsizetype)(uchar)b[at] << 24 | (uchar)b[at + 1] << 16 | (uchar)b[at + 2] << 8 | (uchar)b[at + 3]);
	}
	return out;
}

static int furthest(const QImage &a, const QImage &b)
{
	int most = a.size() == b.size() && !a.isNull() ? 0 : 999;

	for (int y = 0; y < a.height() && most < 999; y++)
		for (int x = 0; x < a.width(); x++) {
			const QRgb p = a.pixel(x, y), q = b.pixel(x, y);

			most = qMax(most, qMax(qAbs(qRed(p) - qRed(q)), qMax(qAbs(qGreen(p) - qGreen(q)), qAbs(qBlue(p) - qBlue(q)))));
		}
	return most;
}

static QByteArray bytes_of(const QString &path)
{
	QFile f(path);

	return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray();
}

static QString written(const QString &path, const QByteArray &bytes)
{
	QFile f(path);

	return f.open(QIODevice::WriteOnly) && f.write(bytes) == bytes.size() ? path : QString();
}

static bool until(const std::function<bool()> &is)
{
	QElapsedTimer t;

	t.start();
	while (!is() && t.elapsed() < 60000) {
		QEventLoop loop;

		QTimer::singleShot(10, &loop, &QEventLoop::quit);
		loop.exec();
	}
	return is();
}

static void made(void)
{
	const QImage whole = picture(300, 200);
	const QByteArray png = as_file(whole, "png");
	fzn_picture_steps s = fzn_picture_steps::of(whole.size());

	CHECK(s.none() && fzn_picture_apply(png, s) == whole, "a picture with nothing done to it is another");
	s.frame = QRect(37, 51, 120, 90);
	CHECK(!s.none() && fzn_picture_apply(png, s) == whole.copy(s.frame), "the part left is not the part chosen, to the pixel");

	/* COVERED, two of them, one half outside of what is left. */
	s.covers = { QRect(50, 60, 20, 10), QRect(20, 130, 40, 40) };
	QImage want = whole.copy(s.frame);
	for (int y = 0; y < want.height(); y++)
		for (int x = 0; x < want.width(); x++)
			if (s.covers[0].contains(s.frame.topLeft() + QPoint(x, y)) || s.covers[1].contains(s.frame.topLeft() + QPoint(x, y)))
				want.setPixel(x, y, qRgb(0, 0, 0));
	CHECK(fzn_picture_apply(png, s) == want, "what was covered is not black, or more than that is");

	/* TURNED, after both. */
	for (s.turns = 1; s.turns < 4; s.turns++) {
		const QImage got = fzn_picture_apply(png, s);
		bool same = got.size() == (s.turns == 2 ? want.size() : want.size().transposed());

		for (int y = 0; y < want.height() && same; y++)
			for (int x = 0; x < want.width() && same; x++) {
				const QRect at = fzn_rect_turned(QRect(x, y, 1, 1), want.size(), s.turns);

				same = got.pixel(at.topLeft()) == want.pixel(x, y);
			}
		CHECK(same, "a picture turned is not the same one on its side");
	}
	CHECK(fzn_rect_turned(QRect(0, 0, 3, 2), QSize(10, 5), 1) == QRect(3, 0, 2, 3), "turned right, the upper left corner is not the upper right");

	/* STEPS OF A PICTURE OF ANOTHER SIZE are done to none. */
	s.size = QSize(301, 200);
	CHECK(fzn_picture_apply(png, s).isNull(), "the steps of one picture were done to another");
}

/* A CAMERA WRITES WHAT IT SAW AS IT WAS HELD, and how to stand it up beside it: eight ways. */
static void stood_up(void)
{
	const QImage stored = photograph(160, 96);

	for (int way = 0; way < 8; way++) {
		const QByteArray jpeg = as_file(stored, "jpeg", way);
		QByteArray again = jpeg;
		QBuffer buf(&again);
		QImageReader reader(&buf, "jpeg");
		QImage upright;
		fzn_picture_made m;

		reader.setAutoTransform(true);
		CHECK(reader.transformation() == QImageIOHandler::Transformations(way) && reader.read(&upright), "the test's own photograph is not turned");
		fzn_picture_steps s = fzn_picture_steps::of(upright.size());
		s.frame = QRect(10, 21, 50, 40);
		s.covers = { QRect(20, 30, 10, 10) };
		const QImage got = fzn_picture_apply(jpeg, s);
		CHECK(furthest(got.copy(12, 21, 38, 19), upright.copy(22, 42, 38, 19)) <= 6, "another part than was chosen is left of a photograph taken on its side");
		CHECK(got.size() == s.frame.size() && got.pixel(10, 9) == qRgb(0, 0, 0) && got.pixel(19, 18) == qRgb(0, 0, 0) && qRed(got.pixel(9, 9)) > 50
		              && qRed(got.pixel(20, 19)) > 50,
		      "another part than was chosen is covered of a photograph taken on its side");
		/* AND STANDS WITHOUT BEING TOLD TO in the new file. */
		m = fzn_picture_make(jpeg, s, "IMG_1.JPG");
		QImageReader plain(m.path);
		CHECK(plain.transformation() == QImageIOHandler::TransformationNone && furthest(plain.read().copy(32, 0, 18, 40), upright.copy(42, 21, 18, 40)) <= 12,
		      "the new file is not upright by its own pixels");
	}
}

/* WHAT A PICTURE CARRIES BESIDE ITS PIXELS is in no byte of the new one. */
static void nothing_else(const QString &dir)
{
	fzn_picture_steps s = fzn_picture_steps::of(QSize(160, 96));
	QByteArray jpeg = as_file(photograph(160, 96), "jpeg", 1);
	const QByteArray words = "SECRET the whole of it, at 59.33 N 18.06 E";

	/* A COMMENT, AND A PART WITH A SMALL COPY OF THE WHOLE IN IT. */
	const QByteArray small = as_file(photograph(40, 24), "jpeg");
	const auto part = [](char code, const QByteArray &of) {
		return QByteArray("\xff", 1) + code + char((of.size() + 2) >> 8) + char((of.size() + 2) & 255) + of;
	};
	jpeg.insert(2, part('\xfe', words) + part('\xe1', "http://ns.adobe.com/xap/1.0/" + words + small) + part('\xe2', "MPF" + words));
	s.frame = QRect(0, 0, 80, 96);
	{
		const QString was = written(dir + "/holiday.JPG", jpeg);
		fzn_picture_made m = fzn_picture_make(jpeg, s, "holiday.JPG");
		const QByteArray got = bytes_of(m.path);

		CHECK(QFileInfo(m.path).fileName() == "holiday.JPG" && got.startsWith("\xff\xd8\xff"), "a photograph did not stay a JPEG of its own name");
		CHECK(!got.isEmpty() && beside(jpeg).size() > 6 && beside(got).isEmpty() && !got.contains("SECRET") && !got.contains("Exif"),
		      "the new photograph holds what the camera wrote, or a small copy of the whole");
		CHECK(got.count("\xff\xd8\xff") == 1, "there is a second picture in the new one");
		CHECK(!(QFileInfo(m.path).permissions() & (QFile::ReadGroup | QFile::ReadOther | QFile::WriteGroup | QFile::WriteOther)),
		      "the new picture can be read by others on this machine");
		CHECK(bytes_of(was) == jpeg, "the person's own file was changed");
		const QString gone = m.path;
		m = fzn_picture_made();
		CHECK(!QFileInfo::exists(gone) && !QFileInfo::exists(QFileInfo(gone).path()), "a picture let go of is still on the disk");
	}
	/* A PNG'S WORDS, ITS PROFILE, and the colours kept under what is clear. */
	QImage clear = picture(160, 96).convertToFormat(QImage::Format_ARGB32);
	for (int y = 0; y < 96; y++)
		for (int x = 0; x < 40; x++)
			clear.setPixelColor(x, y, QColor(200, 10, 10, 0));
	clear.setText("Description", "SECRET, and short"); /* a long one is packed */
	clear.setColorSpace(QColorSpace(QColorSpace::DisplayP3));
	const QByteArray png = as_file(clear, "png");
	s.covers = { QRect(30, 10, 20, 20) };
	const fzn_picture_made m = fzn_picture_make(png, s, "shot.png");
	const QByteArray got = bytes_of(m.path);
	QImage back = QImage::fromData(got, "PNG").convertToFormat(QImage::Format_ARGB32);
	CHECK(beside(png).contains("iCCP") && png.contains("SECRET"), "the test's own PNG holds nothing beside its picture");
	CHECK(QFileInfo(m.path).fileName() == "shot.png" && !got.isEmpty() && beside(got).isEmpty() && !got.contains("SECRET"),
	      "the new screenshot holds the words or the profile of the old one");
	CHECK(back.pixel(5, 5) == 0u, "a colour nobody sees was kept under what is clear");
	CHECK(back.pixel(35, 15) == qRgba(0, 0, 0, 255) && back.pixel(45, 15) == qRgba(0, 0, 0, 255), "a cover over what is clear is clear");
	/* WIDE COLOURS SAID AS ORDINARY ONES, and not the numbers of one read as the other's. */
	CHECK(back.pixel(70, 50) != clear.pixel(70, 50) && qAlpha(back.pixel(70, 50)) == 255, "a wide-colour picture lost its profile and not its numbers");

	/* ITS NAME SAYS WHAT IT IS. */
	const QByteArray bmp = as_file(photograph(160, 96), "bmp");
	s.covers.clear();
	CHECK(QFileInfo(fzn_picture_make(bmp, s, "old.bmp").path).fileName() == "old.png" && QFileInfo(fzn_picture_make(png, s, "../../.png").path).fileName() == "picture.png",
	      "a new picture is called what it is not");
}

/* WHICH MAY BE CHANGED AT ALL. */
static void may(const QString &dir)
{
	const auto opened = [&dir](const char *name, const QByteArray &bytes) {
		QFile in(written(dir + '/' + name, bytes));

		(void)in.open(QIODevice::ReadOnly);
		return fzn_picture_open(in, 96);
	};
	const QByteArray jpeg = as_file(photograph(400, 300), "jpeg");
	const QByteArray frame = QByteArray::fromHex("21f904000a0000002c000000000100010000020244010" "0");
	const fzn_picture_opened well = opened("well.jpg", jpeg);

	CHECK(well.may && well.got.size == QSize(400, 300) && well.got.image.size() == QSize(96, 72), "a photograph may not be changed");
	CHECK(!opened("half.jpg", jpeg.left(jpeg.size() / 2)).may, "a damaged photograph is offered to be changed, and would be sent as a whole one");
	const fzn_picture_opened moves = opened("moves.gif", QByteArray("GIF89a") + QByteArray::fromHex("01000100800000000000ffffff") + frame + frame + ";");
	CHECK(moves.got.moves && !moves.may, "a moving picture is offered to be changed, of which one frame would be left");
	CHECK(opened("words.txt", "no picture at all, and some more words").got.image.isNull(), "words were drawn");
	QImage huge(9000, 9000, QImage::Format_Grayscale8);
	huge.fill(120);
	const fzn_picture_opened large = opened("huge.jpg", as_file(huge, "jpeg"));
	CHECK(!large.may && large.got.said == FZN_PICTURE_TOO_LARGE, "a picture too large to be made is offered to be changed");
	/* A LONG SCREENSHOT is shown wide enough to see what is on it. */
	QFile tall(written(dir + "/tall.png", as_file(picture(700, 9000), "png")));
	(void)tall.open(QIODevice::ReadOnly);
	CHECK(fzn_picture_open(tall, FZN_PICTURE_EDIT_SHOWN_PX).got.image.width() > 500, "a long screenshot is shown a few pixels wide");
}

static void drag(QWidget *w, const QPointF &from, const QPointF &to)
{
	const auto send = [w](QEvent::Type type, const QPointF &at, Qt::MouseButtons held) {
		QMouseEvent e(type, at, w->mapToGlobal(at), type == QEvent::MouseMove ? Qt::NoButton : Qt::LeftButton, held, Qt::NoModifier);

		QApplication::sendEvent(w, &e);
	};

	send(QEvent::MouseButtonPress, from, Qt::LeftButton);
	send(QEvent::MouseMove, (from + to) / 2, Qt::LeftButton);
	send(QEvent::MouseMove, to, Qt::LeftButton);
	send(QEvent::MouseButtonRelease, to, Qt::NoButton);
}

static void key(QWidget *w, int k, Qt::KeyboardModifiers with = Qt::NoModifier)
{
	QKeyEvent e(QEvent::KeyPress, k, with);

	QApplication::sendEvent(w, &e);
}

static void by_hand(const QString &dir)
{
	const QImage whole = picture(1000, 600);
	const QString path = written(dir + "/screen.png", as_file(whole, "png"));
	fzn_picture_edit page;
	QVector<fzn_picture_steps> steps;
	QString file, failed;
	std::unique_ptr<QTemporaryDir> held;
	int opens = 0, dones = 0;

	page.on_open([&opens](bool on) { opens += on ? 1 : 100; });
	page.on_failed([&failed](const QString &why) { failed = why; });
	page.on_done([&](const QVector<fzn_picture_steps> &s, fzn_picture_made *m) {
		dones++;
		steps = s;
		file = m ? m->path : QString();
		held = m ? std::move(m->dir) : nullptr;
	});
	page.resize(360, 480);
	fzn_picture_canvas *c = page.canvas();
	const QList<QPushButton *> b = page.buttons();
	QPushButton *const crop = b[0], *const cover = b[1], *const add = b[2], *const turn = b[3], *const undo = b[4], *const done = b[5], *const cancel = b[6];

	CHECK(!page.open(dir + "/none.png") && !page.opened(), "a page opened on a file that is not there");
	CHECK(page.open(path) && page.opened() && !page.ready() && !done->isEnabled() && page.said() == "Opening the picture...",
	      "a picture is read while the window waits");
	CHECK(until([&page]() { return page.ready(); }) && done->isEnabled() && !undo->isEnabled() && add->isHidden()
	              && page.said() == "Drag the frame's corners to the part to be sent: 1000 by 600 pixels.",
	      "the picture was not opened");
	QCoreApplication::processEvents();

	/* THE FRAME BY ITS CORNERS, its edges and its middle. */
	QRectF f = c->on_screen(c->held());
	const double at_scale = f.width() / 1000;
	drag(c, f.topLeft(), f.topLeft() + QPointF(100, 50) * at_scale);
	CHECK(c->steps().frame == QRect(100, 50, 900, 550), "the frame's corner did not go where it was dragged");
	f = c->on_screen(c->held());
	drag(c, QPointF(f.right(), f.center().y()), QPointF(f.right() - 400 * at_scale, f.center().y() + 60));
	CHECK(c->steps().frame == QRect(100, 50, 500, 550), "an edge dragged took more with it than itself");
	drag(c, c->on_screen(c->held()).center(), c->on_screen(c->held()).center() + QPointF(1000, 0));
	CHECK(c->steps().frame == QRect(500, 50, 500, 550), "the frame moved did not stop at the picture's end, or lost its size");
	f = c->on_screen(c->held());
	drag(c, f.topLeft(), f.bottomRight() + QPointF(200, 200));
	CHECK(c->steps().frame.size() == QSize(FZN_PICTURE_EDIT_LEAST, FZN_PICTURE_EDIT_LEAST), "the frame was dragged to nothing, or inside out");
	undo->click();
	undo->click();
	undo->click();
	CHECK(c->steps().frame == QRect(100, 50, 900, 550) && undo->isEnabled(), "Undo did not take back one step at a time");
	undo->click();
	CHECK(c->steps().none() && !undo->isEnabled() && !page.changed(), "Undo did not go back to the picture as it was");
	undo->click();

	/* BY KEYS: moved, sized, finely; and a run of them one step. */
	key(c, Qt::Key_Left, Qt::ShiftModifier);
	key(c, Qt::Key_Left, Qt::ShiftModifier);
	key(c, Qt::Key_Up, Qt::ShiftModifier | Qt::ControlModifier);
	const int arrow = (1000 - c->steps().frame.width()) / 2;
	CHECK(arrow > 1 && c->steps().frame == QRect(0, 0, 1000 - 2 * arrow, 599), "Shift and an arrow did not size the frame");
	(void)fzn_test_heard();
	fzn_test_heard().clear();
	key(c, Qt::Key_Right);
	key(c, Qt::Key_Down, Qt::ControlModifier);
	key(c, Qt::Key_Down, Qt::ControlModifier);
	CHECK(c->steps().frame == QRect(arrow, 1, 1000 - 2 * arrow, 599), "the arrows did not move the frame, or took it past the end");
	CHECK(fzn_test_heard().join(' ').contains(QStringLiteral("%1 from the left and 1 from the top").arg(arrow)), "a screen reader is not told where the frame is");
	key(c, Qt::Key_Z, Qt::ControlModifier);
	CHECK(c->steps().frame == QRect(0, 0, 1000 - 2 * arrow, 599), "Control and Z did not take back a run of arrows");
	key(c, Qt::Key_Z, Qt::ControlModifier);

	/* COVERED, as it is seen: on a picture cut and turned. */
	f = c->on_screen(c->held());
	drag(c, f.topLeft(), f.topLeft() + QPointF(200, 0) * at_scale);
	const QRect frame = c->steps().frame;
	turn->click();
	CHECK(c->steps().turns == 1 && c->held().size() == frame.size().transposed() && page.said().endsWith("600 by 800 pixels."), "the frame did not turn with the picture");
	cover->click();
	CHECK(c->covering() && !add->isHidden() && c->view() == c->held().united(c->view()) && c->view().size() == QSize(600, 800), "to cover, something else is shown than is sent");
	f = c->on_screen(c->view());
	drag(c, f.topLeft() + QPointF(40, 50), f.topLeft() + QPointF(90, 80));
	CHECK(c->steps().covers.size() == 1, "a cover drawn is not there");
	const double scale = f.width() / 600;
	const QRect drawn = fzn_rect_turned(c->steps().covers.value(0), QSize(1000, 600), 1).translated(-c->view().topLeft());
	CHECK(drawn.x() <= 40 / scale && drawn.right() + 1 >= 90 / scale && drawn.y() <= 50 / scale && drawn.bottom() + 1 >= 80 / scale
	              && drawn.width() < 50 / scale + 3 && drawn.height() < 30 / scale + 3,
	      "a pixel the hand went over is not covered");
	drag(c, f.center(), f.center() + QPointF(1, 1));
	CHECK(c->steps().covers.size() == 1, "a tap is a cover");
	add->click();
	CHECK(c->steps().covers.size() == 2 && c->held().center() != QPoint(), "Add a cover put none");
	const QRect middle = c->held();
	key(c, Qt::Key_Right, Qt::ControlModifier);
	key(c, Qt::Key_Down, Qt::ShiftModifier | Qt::ControlModifier);
	CHECK(c->held() == QRect(middle.x() + 1, middle.y(), middle.width(), middle.height() + 1), "right is not right on a picture turned");
	key(c, Qt::Key_Space);
	CHECK(c->steps().covers.size() == 3, "Space did not add a cover");
	undo->click();
	CHECK(c->steps().covers.size() == 2, "Undo did not take a cover back");
	fzn_test_shot(&page, "picture_edit_cover");
	crop->click();
	fzn_test_shot(&page, "picture_edit_crop");
	page.show();
	QCoreApplication::processEvents();

	/* DONE: made beside the window, of all of it. */
	opens = 0;
	done->click();
	CHECK(page.making() && !done->isEnabled() && !c->isEnabled() && cancel->isEnabled() && page.said() == "Making the picture..." && !dones,
	      "the picture is made while the window waits");
	CHECK(until([&page]() { return !page.opened(); }) && dones == 1 && opens == 100 && !file.isEmpty(), "Done made no picture");
	const QImage got(file);
	QImage want = whole;
	{
		QPainter p(&want);
		for (const QRect &r : steps.value(steps.size() - 1).covers)
			p.fillRect(r, Qt::black);
	}
	want = want.copy(frame).transformed(QTransform().rotate(90));
	CHECK(got.convertToFormat(QImage::Format_RGB32) == want, "the picture made is not what the page showed");

	/* OPENED AGAIN, what was covered can still be had back. */
	(void)page.open(path, steps);
	CHECK(until([&page]() { return page.ready(); }) && c->steps() == steps.last() && undo->isEnabled() && !page.changed(), "a picture opened again lost its steps");
	while (undo->isEnabled())
		undo->click();
	CHECK(c->steps().none() && page.done() && dones == 2 && file.isEmpty() && !page.opened(), "a picture with every step taken back was made anew");

	/* LET GO OF, by Cancel and by Escape: nobody told. */
	for (int i = 0; i < 2; i++) {
		(void)page.open(path);
		(void)until([&page]() { return page.ready(); });
		turn->click();
		CHECK(page.changed(), "a picture turned is not changed");
		if (i)
			key(c, Qt::Key_Escape);
		else
			cancel->click();
		CHECK(!page.opened() && dones == 2, "Cancel or Escape did not leave the picture as it was");
	}
	/* AND WHILE IT IS MADE: what comes of it goes, and nobody is told. */
	(void)page.open(path);
	(void)until([&page]() { return page.ready(); });
	turn->click();
	(void)page.done();
	cancel->click();
	QThreadPool::globalInstance()->waitForDone();
	(void)until([t = std::make_shared<int>(0)]() { return ++*t > 20; });
	CHECK(dones == 2 && !page.opened(), "a picture let go of while it was made was sent all the same");

	/* ONE THAT CANNOT BE CHANGED, said. */
	(void)page.open(written(dir + "/broken.png", bytes_of(path).left(3000)));
	CHECK(until([&page]() { return !page.opened(); }) && failed == "This picture cannot be changed here.", "a broken picture was opened, or not said to be");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	QTemporaryDir dir;

	qInstallMessageHandler([](QtMsgType, const QMessageLogContext &, const QString &) {});
	made();
	stood_up();
	nothing_else(dir.path());
	may(dir.path());
	by_hand(dir.path());
	printf("gui picture_edit_test: %d checks, %d failed\n", checks, failures);
	return failures != 0;
}
