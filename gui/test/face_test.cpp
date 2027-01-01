/*
 * A PERSON'S PICTURE, sec 2225: made small and plain where it is chosen, so that the node's own
 * rule takes it; drawn in a circle, sharp, or the initial; and read from the node off the
 * window's thread, once for all the views, and only what changed.
 */
#include "../face.h"
#include "picture_node.h"

#include <QApplication>
#include <QPainter>
#include <QWidget>

#include <cstdio>

extern "C" {
#include "../../node/person_picture.h"
}

static int checks, failures;
#define CHECK(ok, what)                                                                          \
	do {                                                                                     \
		checks++;                                                                        \
		if (!(ok)) {                                                                     \
			failures++;                                                              \
			fprintf(stderr, "  FAIL face_test.cpp:%d: %s\n", __LINE__, what);        \
		}                                                                                \
	} while (0)

static size_t no_lines(void *, const char *, char *, size_t) { return 0; }

/* As a camera's: no two pixels alike, which no PNG makes small. */
static QImage noisy(int w, int h)
{
	QImage i(w, h, QImage::Format_RGB32);
	uint32_t r = 1;

	for (int y = 0; y < h; y++)
		for (int x = 0; x < w; x++) {
			r = r * 1664525u + 1013904223u;
			i.setPixel(x, y, qRgb((x * 255 / w + (r >> 27)) & 255, (y * 255 / h + (r >> 28)) & 255, r >> 24));
		}
	return i;
}

static QByteArray file_of(const QImage &i, const char *format, int quality = -1)
{
	QByteArray out;
	QBuffer to(&out);

	to.open(QIODevice::WriteOnly);
	(void)i.save(&to, format, quality);
	return out;
}

static bool taken(const QByteArray &b) { return !fzn_person_picture_refused((const uint8_t *)b.constData(), (size_t)b.size()); }

static void test_made()
{
	/* A PHONE'S PHOTOGRAPH, wide, that says where it was taken. */
	QImage photo = noisy(1600, 1000);
	photo.setText(QStringLiteral("Comment"), QStringLiteral("taken at home"));
	photo.setColorSpace(QColorSpace(QColorSpace::DisplayP3));
	QByteArray jpeg = file_of(photo, "JPG", 95);
	jpeg.insert(2, QByteArray("\xff\xe1\x00\x0aGPSXhome", 12));
	CHECK(!taken(jpeg), "fixture: the node's rule takes a camera's file as it is");
	const QByteArray made = fzn_face_made(jpeg);
	const QImage is = QImage::fromData(made);
	CHECK(is.size() == QSize(256, 256), "a large picture was not made 256 by 256");
	CHECK(!made.isEmpty() && (size_t)made.size() <= FZN_RPC_PICTURE_MAX && taken(made),
	      "a photograph made ready is refused by the node's own rule");
	CHECK(!made.contains("home") && !made.contains("ICC") && !made.contains("Exif"), "what the file said went along with the picture");

	/* THE MIDDLE OF IT, not all of it squeezed. */
	QImage wide(600, 200, QImage::Format_RGB32);
	wide.fill(Qt::red);
	{
		QPainter p(&wide);

		p.fillRect(200, 0, 200, 200, Qt::blue);
	}
	const QByteArray plain = fzn_face_made(file_of(wide, "PNG"));
	const QImage mid = QImage::fromData(plain);
	CHECK(mid.size() == QSize(200, 200), "a small picture was enlarged, or not cut square");
	CHECK(mid.pixelColor(2, 100) == QColor(Qt::blue) && mid.pixelColor(197, 100) == QColor(Qt::blue), "not the middle was kept");
	CHECK(plain.startsWith("\x89PNG") && taken(plain), "a plain drawing was not kept as a PNG the node takes");

	/* WHAT IS TRANSPARENT stands on white, the same at everybody. */
	QImage clear(100, 100, QImage::Format_ARGB32);
	clear.fill(Qt::transparent);
	CHECK(QImage::fromData(fzn_face_made(file_of(clear, "PNG"))).pixelColor(50, 50) == QColor(Qt::white), "what is transparent is not white");
	CHECK(fzn_face_made("no picture at all, but words enough to look like a file").isEmpty() && fzn_face_made(QByteArray()).isEmpty(),
	      "a file that is no picture was made into one");
	CHECK(fzn_face_made(jpeg, 2000).size() <= 2000, "a picture that cannot be made small enough was given all the same");
}

static void test_drawn()
{
	const QByteArray a(32, '\x11'), b(32, '\x77');
	const QImage red = QImage::fromData(picture_bytes(Qt::darkRed));
	const QPixmap at_two = fzn_face_draw(red, "bea", a, 32, 2.0);
	const QImage i = at_two.toImage();

	CHECK(i.size() == QSize(64, 64) && at_two.devicePixelRatio() == 2.0, "on a scaled screen a face is not drawn with all its pixels");
	CHECK(i.pixelColor(48, 32) == QColor(Qt::darkRed) && qAlpha(i.pixel(0, 0)) == 0 && qAlpha(i.pixel(63, 63)) == 0,
	      "a picture is not drawn, or not in a circle");
	CHECK(fzn_face_draw(QImage(), "bea", a, 32, 1.0).toImage() != fzn_face_draw(QImage(), "bea", b, 32, 1.0).toImage(),
	      "two contacts of one name look alike");
	CHECK(fzn_face_initial(QString::fromUtf8("  åsa")) == QString::fromUtf8("Å")
	              && fzn_face_initial(QString::fromUtf8("\xf0\x9f\x98\x80 z")).size() == 2 && fzn_face_initial(" ").isEmpty(),
	      "an initial is not the first letter, whole");
	/* NO NAME: a head, not an empty circle. */
	const QImage nobody = fzn_face_draw(QImage(), QString(), a, 64, 1.0).toImage();
	CHECK(nobody.pixelColor(32, 23) == QColor(Qt::white) && nobody.pixelColor(32, 4).name() == fzn_face_colour(QString(), a).name(),
	      qPrintable(QStringLiteral("nobody is not drawn as a head: %1 on %2").arg(nobody.pixelColor(32, 23).name(), nobody.pixelColor(32, 4).name())));

	/* SOMEBODY ELSE'S BYTES: too many pixels, cut short, and no picture. */
	CHECK(fzn_face_read(file_of(QImage(4000, 4000, QImage::Format_RGB32), "PNG")).isNull(), "a picture of 16 million pixels was drawn");
	CHECK(fzn_face_read(file_of(noisy(200, 200), "JPG").left(3000)).isNull(), "half a picture was drawn");
	CHECK(fzn_face_read("nothing").isNull() && !fzn_face_read(picture_bytes(Qt::blue)).isNull(), "what is none was drawn, or one that is was not");
}

static void test_held()
{
	const QByteArray bea(32, '\x11'), cy(32, '\x22');
	QWidget one, two;
	picture_node node;
	int told = 0, told_two = 0;
	fzn_faces faces(&one, no_lines, nullptr, [&]() { told++; });
	fzn_faces other(&two, no_lines, nullptr, [&]() { told_two++; });

	faces.look();
	CHECK(!faces.can_ask(), "pictures are asked for over a callback that carries lines");
	faces.answer_binary(picture_node::answer, &node);
	other.answer_binary(picture_node::answer, &node);
	node.add(bea, picture_bytes(Qt::darkGreen));
	node.add(cy, picture_bytes(Qt::darkBlue));
	faces.look();
	CHECK(!told && !faces.has(bea), "the view was called from within look");
	CHECK(picture_until([&]() { return told == 1; }) && faces.has(bea) && faces.has(cy) && faces.known(), "the node's pictures did not come");
	CHECK(faces.face("bea", bea, 32, 1.0).toImage().pixelColor(24, 16) == QColor(Qt::darkGreen), "bea's picture is not drawn");
	CHECK(!node.on_window, "the node was asked on the window's thread");

	/* ONCE FOR EVERY VIEW, and not again at each refresh. */
	other.look();
	CHECK(picture_until([&]() { return told_two == 1; }) && other.has(bea) && node.gets == 2, "a picture another view has was read again");
	const int lists = node.lists;
	for (int i = 0; i < 20; i++)
		faces.look();
	QThread::msleep(50);
	QCoreApplication::processEvents();
	CHECK(node.lists == lists, "each refresh asks the node for the pictures again");

	/* TOLD OF A CHANGE: only that one is read. */
	node.add(bea, picture_bytes(Qt::darkMagenta));
	faces.picture_event();
	CHECK(picture_until([&]() { return told == 2; }) && node.gets == 3
	              && faces.face("bea", bea, 32, 1.0).toImage().pixelColor(24, 16) == QColor(Qt::darkMagenta),
	      "a changed picture was not drawn, or more than it was read");
	node.add(bea, QByteArray());
	faces.picture_event();
	CHECK(picture_until([&]() { return told == 3; }) && !faces.has(bea)
	              && faces.face("bea", bea, 32, 1.0).toImage() == fzn_face_draw(QImage(), "bea", bea, 32, 1.0).toImage(),
	      "a picture taken away did not give way to the initial");

	/* NOTHING NEW, nothing drawn again; and two events at once are both seen. */
	const auto listed = [&]() {
		QMutexLocker hold(&node.lock);

		return node.lists;
	};
	const int before = listed();
	faces.picture_event();
	for (int i = 0; i < 2500 && listed() == before; i++)
		QThread::msleep(2);
	/* THE NODE HAS SAID that bea has none, and the window has not heard it yet. */
	node.add(bea, picture_bytes(Qt::darkCyan));
	faces.picture_event();
	CHECK(picture_until([&]() { return faces.has(bea); }), "an event while the node was being asked was lost");

	/* ONE THAT IS NO PICTURE is held, and the initial drawn. */
	node.add(cy, "\xff\xd8 and then nothing");
	faces.picture_event();
	CHECK(picture_until([&]() { return faces.bytes(cy).size() == 19; })
	              && faces.face("cy", cy, 32, 1.0).toImage() == fzn_face_draw(QImage(), "cy", cy, 32, 1.0).toImage(),
	      "what cannot be drawn did not give way to the initial");
}

/* WHAT PEOPLE CALL THEMSELVES, sec 2267: apart from a contact's name, two of one name apart. */
static void test_called()
{
	const QByteArray ann(32, '\x11'), other(32, '\x22'), own(32, '\0');
	QWidget w;
	picture_node node;
	int told = 0;
	fzn_faces faces(&w, no_lines, nullptr, [&]() { told++; });

	faces.answer_binary(picture_node::answer, &node);
	node.call(ann, "Ann");
	node.call(own, "Me");
	faces.look();
	CHECK(picture_until([&]() { return told == 1; }) && faces.called(ann) == "~Ann" && faces.called(other).isEmpty() && faces.my_name() == "Me"
	              && faces.names_known(),
	      "what somebody calls themselves did not come, or reads as a contact's name");
	CHECK(faces.writer("1111111111111111") == "~Ann" && faces.writer("2222222222222222") == "2222222222222222" && faces.writer("ann") == "ann"
	              && faces.writer("0000000000000000") == "0000000000000000",
	      "a line's writer is not named by their own word, or somebody else is");
	node.call(other, "ann");
	node.call(own, "Ann");
	const unsigned drawn = faces.names_drawn();
	faces.picture_event();
	CHECK(picture_until([&]() { return told == 2; }) && faces.called(ann) == "~Ann (1111)" && faces.called(other) == "~ann (2222)"
	              && faces.names_drawn() != drawn,
	      "two who call themselves the same read as one");
	node.call(other, QByteArray());
	faces.picture_event();
	CHECK(picture_until([&]() { return told == 3; }) && faces.called(other).isEmpty() && faces.called(ann) == "~Ann", "a name taken back is shown");
}

static void test_an_old_node()
{
	QWidget w;
	picture_node node;
	int told = 0;
	fzn_faces faces(&w, no_lines, nullptr, [&]() { told++; });

	node.old = true;
	faces.answer_binary(picture_node::answer, &node);
	faces.look();
	QElapsedTimer t;
	t.start();
	while (t.elapsed() < 200)
		QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
	CHECK(!told && !faces.known(), "a node of before pictures is said to know of them");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);

	test_made();
	test_drawn();
	test_held();
	test_called();
	test_an_old_node();
	printf("face_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
