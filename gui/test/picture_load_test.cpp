/*
 * A PICTURE FROM SOMEBODY ELSE, sec 2196: what each known way of making a reader
 * work for a minute comes to, that what a phone or a program honestly writes is
 * drawn and said to be whole, and a fuzzer for the ways nobody has thought of.
 *
 *     picture_load_test [SECONDS [FILE...]]
 *
 * THE FUZZER takes a picture apart by its own format -- a JPEG's segments, a PNG's
 * chunks, a GIF's blocks -- and puts it together otherwise: a part again a thousand
 * times, gone, elsewhere, another picture's, one no list has, a marker with no
 * length, more packed than is shown. Then it asks what a window asks, and THE TIME
 * OF THIS THREAD IS THE ANSWER: past what the picture's size and its scans may take,
 * the picture is kept in FZN_FUZZ_OUT (or named by its seed) and the test fails. It
 * knows nothing of what is wrong with a picture, only that it took too long.
 *
 * Its own seeds and three seconds in `make test`, the same each time; FZN_FUZZ_SEED
 * for others. It ends by its own clock.
 */
#include "../picture_load.h"
#include "../call_screen.h"
#include "../call_video.h"
#include "packed_picture.h"

#include <QColorSpace>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFileInfo>
#include <QGuiApplication>
#include <QPainter>
#include <QRandomGenerator>
#include <QTimer>

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <vector>

#include <fcntl.h>
#include <unistd.h>

static int checks, failures;
#define CHECK(ok, what)                                                                          \
	do {                                                                                     \
		checks++;                                                                        \
		if (!(ok)) {                                                                     \
			failures++;                                                              \
			fprintf(stderr, "  FAIL picture_load_test.cpp:%d: %s\n", __LINE__, what);     \
		}                                                                                \
	} while (0)

static double cpu_ms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t);
	return (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6;
}

static QImage photograph(int w, int h)
{
	QImage i(w, h, QImage::Format_RGB32);

	for (int y = 0; y < h; y++)
		for (int x = 0; x < w; x++)
			i.setPixel(x, y, qRgb(x * 255 / w, y * 255 / h, (x * 7 ^ y * 13) & 63));
	return i;
}

/* A GIF of `w` by `h`, `codes` codes in it, each new one a pixel longer than the
 * last until there are 4096, and that one over and over. */
static QByteArray gif_long(int w, int h, int codes)
{
	QByteArray g("GIF89a"), data;
	const auto le = [&g](int v) { g += (char)(v & 0xff); g += (char)(v >> 8); };
	quint64 held = 0;
	int bits = 0, size = 3, next = 6;
	const auto put = [&](int code) {
		held |= (quint64)code << bits;
		for (bits += size; bits >= 8; bits -= 8, held >>= 8)
			data += (char)(held & 0xff);
	};

	le(w);
	le(h);
	g += QByteArray::fromHex("800000000000ff0000") + QByteArray(",\0\0\0\0", 5);
	le(w);
	le(h);
	g += QByteArray("\0\x02", 2);
	put(4);
	put(0);
	for (int i = 1; i < codes; i++) {
		put(next < 4096 ? next : 4095);
		if (next < 4096 && ++next == 1 << size && size < 12)
			size++;
	}
	put(5);
	data += (char)held;
	data += (char)(held >> 8);
	for (qsizetype at = 0; at < data.size(); at += 255) {
		const QByteArray part = data.mid(at, 255);

		g += (char)part.size();
		g += part;
	}
	return g + QByteArray("\0;", 2);
}

/* `jpeg` with `what` before each of its markers `code`. */
static QByteArray before_each(const QByteArray &jpeg, char code, const QByteArray &what)
{
	QByteArray out = jpeg;
	const QByteArray marker = QByteArray("\xff", 1) + code;

	return out.replace(marker, what + marker);
}

static fzn_picture_got read(const QByteArray &b) { return fzn_picture_read(b, QSize(240, 240)); }

static bool tile(const QByteArray &b)
{
	return !fzn_screen_tile_decode(reinterpret_cast<const uint8_t *>(b.constData()), (size_t)b.size()).isNull();
}

/* THE WAYS FOUND BY HAND, each refused for what it is and in no time. */
static void known(void)
{
	const QImage small = photograph(256, 128);
	const QByteArray jpeg = fzn_test_saved(photograph(800, 600), "JPG"), steps = fzn_test_saved(small, "JPG", true),
	                 png = fzn_test_saved(small, "PNG");
	const QByteArray scans = fzn_test_scans(small, 200000), few = fzn_test_scans(small, 8000);

	/* A MARKER WITH NO LENGTH before each scan. */
	const double began = cpu_ms();
	const fzn_picture_got hid = read(before_each(scans, '\xda', QByteArray("\xff\x01", 2)));
	CHECK(hid.said == FZN_PICTURE_TOO_LARGE && hid.image.isNull(), "scans behind a marker with no length were not counted");
	CHECK(!tile(before_each(few, '\xda', QByteArray("\xff\x01", 2))) && !tile(before_each(steps, '\xda', QByteArray("\xff\x01", 2))),
	      "a call's tile with a marker no program writes was drawn");
	/* AND A FILE THAT HAS ONE, or bytes between two parts, is its picture still. */
	for (const QByteArray &odd : { QByteArray("\xff\x01", 2), QByteArray("\xff\xff\xff", 3), QByteArray("\0\0ab", 4), QByteArray("\xff\xd3", 2),
	                              QByteArray("\xff\x00\xff\x01", 4) }) {
		const fzn_picture_got got = read(before_each(jpeg, '\xc4', odd));

		CHECK(got.said == FZN_PICTURE_WELL && got.image == read(jpeg).image, "a photograph with bytes between its parts was not drawn");
	}
	/* TWENTY THOUSAND PARTS BESIDE IT, of nothing: found by the fuzzer. */
	for (const char code : { '\xe1', '\xfe' }) {
		const double from = cpu_ms();
		const fzn_picture_got got = read(jpeg.left(2) + (QByteArray("\xff", 1) + code + QByteArray("\0\x02", 2)).repeated(100000) + jpeg.mid(2));

		CHECK(got.said == FZN_PICTURE_WELL && got.image == read(jpeg).image && cpu_ms() - from < 2000.0,
		      "a photograph with many parts beside it held its reader, or was not drawn");
	}
	/* A MARKER no JPEG here has, before the picture and in the middle of it. */
	CHECK(read(before_each(jpeg, '\xda', QByteArray("\xff\xc3\x00\x04\x00\x00", 6))).image.isNull(), "a part that is not read was let through");
	{
		QByteArray cut = jpeg;

		cut.insert(cut.size() / 2, QByteArray("\xff\xb0\x00\x02", 4));
		const fzn_picture_got got = read(cut);
		CHECK(got.said == FZN_PICTURE_DAMAGED && !got.image.isNull(), "a photograph broken half way was not drawn so far, or not said to be damaged");
	}

	/* A CHUNK BEFORE THE HEADER hid what the picture packs. */
	const QByteArray long_rows = fzn_test_long_rows(100000000);
	for (const QByteArray &first : { fzn_test_chunk("abCd", QByteArray()), fzn_test_chunk("tEXt", QByteArray("a\0b", 3)) }) {
		const fzn_picture_got got = read(long_rows.left(8) + first + long_rows.mid(8));

		CHECK(got.image.isNull(), "a PNG that does not begin with its header was drawn");
		CHECK(!tile(png.left(8) + first + png.mid(8)), "a tile that does not begin with its header was drawn");
	}
	/* A SECOND HEADER, larger; the picture in two runs; what is after the end. */
	{
		const QByteArray header = png.mid(8, 25), end = fzn_test_chunk("IEND", QByteArray());
		const QByteArray other = fzn_test_chunk("tEXt", QByteArray("a\0b", 3));

		CHECK(!tile(png.left(33) + header + png.mid(33)) && !tile(png + end) && !tile(png + QByteArray(1, '\0')), "a tile with more than a picture was drawn");
		CHECK(read(png.left(33) + header + png.mid(33)).said == FZN_PICTURE_WELL && read(png + other).said == FZN_PICTURE_WELL
		              && read(png.chopped(12) + other + end).said == FZN_PICTURE_WELL,
		      "a PNG with a chunk more was not drawn without it");
	}

	/* A GIF'S PACKING, past its last row. */
	const fzn_picture_got long_gif = read(gif_long(64, 64, 1000000));
	CHECK(long_gif.said == FZN_PICTURE_TOO_LARGE && long_gif.image.isNull(), "a GIF that packs a thousand times its picture was unpacked");
	CHECK(read(gif_long(512, 512, 700)).said == FZN_PICTURE_WELL, "a GIF that packs its own rows was refused");
	{
		/* A CODE IT HAS NOT MADE, from which its reader goes on: read up to it. */
		QByteArray odd = gif_long(64, 64, 1000000);
		const qsizetype first = odd.indexOf(QByteArray(",\0\0\0\0", 5)) + 12;

		/* Clear, a pixel, and then 7, where 6 is the next to be made. */
		odd[first] = '\xc4';
		odd[first + 1] = '\x01';
		const fzn_picture_sifted sifted = fzn_picture_sift(odd);
		CHECK(!sifted.heavy && !sifted.whole && sifted.bytes.size() < 64, "a GIF was read on from a code it has not made");
	}
	const double took = cpu_ms() - began;
	CHECK(took < 3000.0, "what is refused was read first");
	if (failures)
		fprintf(stderr, "    %.0f ms\n", took);
}

/* WHAT IS HONESTLY WRITTEN is drawn, and said to be whole. */
static void honest(void)
{
	const QByteArray jpeg = fzn_test_saved(photograph(800, 600), "JPG");

	/* A FILM BEHIND A PHOTOGRAPH, as phones write one, its bytes holding a scan's
	 * beginning and no end after it. */
	CHECK(read(jpeg + QByteArray("\0\0\0\x18""ftypmp42", 12) + QByteArray(5000, 'm') + QByteArray("\xff\xda", 2) + QByteArray(5000, 'n')).said
	              == FZN_PICTURE_WELL,
	      "a phone's moving photograph was said to be damaged");
	CHECK(read(jpeg + fzn_test_saved(photograph(200, 150), "JPG")).said == FZN_PICTURE_WELL, "a photograph with a small one behind it was said to be damaged");
	CHECK(read(jpeg.chopped(2)).said == FZN_PICTURE_DAMAGED && read(jpeg.chopped(2) + QByteArray(4000, 'm')).said == FZN_PICTURE_DAMAGED,
	      "a photograph with no end was said to be whole");
	{
		QFile f(QStringLiteral("/tmp/fzn-picture-%1.jpg").arg(QCoreApplication::applicationPid()));
		const auto damaged = [&f](const QByteArray &b) {
			const bool put = f.open(QIODevice::WriteOnly) && f.write(b) == b.size();
			f.close();
			return put && fzn_picture_file_damaged(f.fileName());
		};
		CHECK(!damaged(jpeg + QByteArray("\xff\xda", 2) + QByteArray(5000, 'n')) && damaged(jpeg.left(jpeg.size() / 2)),
		      "its sender is told that a phone's moving photograph is damaged, or not that a cut one is");
		CHECK(!fzn_picture_chosen(f.fileName(), QSize(4096, 4096)).isNull(), "a picture chosen by hand was not read");
		CHECK(!damaged("<svg xmlns='http://www.w3.org/2000/svg' width='9' height='9'><rect width='9' height='9'/></svg>")
		              && fzn_picture_chosen(f.fileName(), QSize(4096, 4096)).isNull(),
		      "a drawing chosen by hand was read as a picture");
		f.remove();
	}

	/* A SCREENSHOT ROLLED DOWN A PAGE, and one of 16 bits a colour. */
	QImage tall(1080, 26400, QImage::Format_RGB32);
	tall.fill(QColor(240, 240, 240));
	const fzn_picture_got page = read(fzn_test_saved(tall, "PNG"));
	CHECK(page.said == FZN_PICTURE_WELL && page.image.height() == 240, "a tall screenshot was not shown");
	QImage deep(300, 200, QImage::Format_RGBX64);
	deep.fill(Qt::red);
	CHECK(read(fzn_test_saved(deep, "PNG")).said == FZN_PICTURE_WELL, "a picture of 16 bits a colour was not drawn");
	{
		/* 8064 BY 6048 OF THEM is more than Qt holds: not damaged. */
		QImage large(8064, 6048, QImage::Format_RGBX64);
		large.fill(Qt::red);
		CHECK(read(fzn_test_saved(large, "PNG")).said == FZN_PICTURE_TOO_LARGE, "a whole picture of 16 bits a colour was said to be damaged");
	}

	/* A PHONE'S OWN KIND is said for what it is, whatever it is called. */
	const QByteArray heic = QByteArray("\0\0\0\x18""ftypheic", 12) + QByteArray(100, '\0'), film = QByteArray("\0\0\0\x18""ftypmp42", 12);
	CHECK(read(heic).said == FZN_PICTURE_PHONES && read(film).said == FZN_PICTURE_NONE && fzn_picture_phones_named("IMG_1.HEIC")
	              && !fzn_picture_phones_named("heic.jpg") && fzn_picture_words(FZN_PICTURE_PHONES, false).contains("HEIC"),
	      "a phone's HEIC was not said to be one");

	/* ONE TOO LARGE TO PLAY stays still, and says so. */
	{
		QByteArray two = gif_long(3000, 2000, 700).chopped(1), one = two.mid(two.indexOf(QByteArray(",\0\0\0\0", 5)));
		const fzn_picture_got got = read(two + one + ';');

		CHECK(got.moves && got.still && got.bytes.isEmpty() && fzn_picture_words(got.said, got.moves, got.still).contains("too large to play"),
		      "a moving picture of six million pixels was to be played on the window's thread");
	}
}

/* A LARGE ONE IS DRAWN BESIDE THE WINDOW, which goes on; a small one at once. */
static void beside(void)
{
	fzn_picture_job job;
	QImage large(6000, 4000, QImage::Format_RGB32);
	bool done = false;
	fzn_picture_got got;
	const auto told = [&](const fzn_picture_got &g) {
		got = g;
		done = true;
	};

	large.fill(Qt::blue);
	const QByteArray big = fzn_test_saved(large, "JPG", true);
	CHECK(job.start(fzn_test_saved(photograph(200, 100), "PNG"), QSize(100, 100), false, told) && done && got.image.width() == 100 && !job.running(),
	      "a small picture was not drawn at once");
	done = false;
	const double began = cpu_ms();
	CHECK(job.start(big, QSize(100, 100), false, told) && !done && job.running() && !job.start(big, QSize(9, 9), false, told),
	      "a large picture was drawn before its window went on");
	QElapsedTimer t;
	t.start();
	while (job.running() && t.elapsed() < 60000) {
		QEventLoop l;

		QTimer::singleShot(20, &l, &QEventLoop::quit);
		l.exec();
	}
	CHECK(done && got.said == FZN_PICTURE_WELL && got.image.width() == 100, "a large picture was never drawn");
	const double took = cpu_ms() - began;
	CHECK(took < 100.0, "a large picture was drawn on the window's thread");
	if (took >= 100.0)
		fprintf(stderr, "    %.0f ms, of %lld bytes\n", took, (long long)big.size());
	/* THE NEXT BEGUN FROM WHAT IS TOLD, as a list of them does. */
	int came = 0;
	const std::function<void(const fzn_picture_got &)> next = [&](const fzn_picture_got &) {
		if (++came < 3)
			CHECK(job.start(big, QSize(100, 100), false, next), "the next picture is not begun when one is done");
	};
	CHECK(job.start(big, QSize(100, 100), false, next), "fixture: the first of three");
	for (t.start(); job.running() && t.elapsed() < 60000;)
		QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
	CHECK(came == 3, "three large pictures one after another were not all drawn");
	done = false;
	CHECK(job.start(big, QSize(100, 100), false, told), "fixture: another");
	job.cancel();
	QThreadPool::globalInstance()->waitForDone();
	t.start();
	while (t.elapsed() < 300)
		QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
	CHECK(!done && !job.running(), "a picture let go was told of");
}

/* ---- the fuzzer ---- */

typedef std::vector<QByteArray> parts_t;

/* A PICTURE IN ITS PARTS, put together by joining them. */
static parts_t apart(const QByteArray &b)
{
	parts_t out;
	qsizetype from = 0, at;

	if (b.startsWith("\xff\xd8")) {
		for (at = 2; at + 1 < b.size(); at++) {
			const uchar c = (uchar)b[at + 1];

			if ((uchar)b[at] != 0xff || c == 0 || c == 0xff || (c >= 0xd0 && c <= 0xd7))
				continue;
			out.push_back(b.mid(from, at - from));
			from = at;
			/* PAST A SEGMENT'S OWN BYTES, whatever they look like. */
			if (c != 0xda && c != 0xd9 && at + 3 < b.size())
				at += 1 + ((uchar)b[at + 2] << 8 | (uchar)b[at + 3]);
		}
	} else if (b.startsWith("\x89PNG")) {
		for (at = 8; at + 12 <= b.size();) {
			out.push_back(b.mid(from, at - from));
			from = at;
			at += 12 + (qsizetype)fzn_png_chunk(reinterpret_cast<const uint8_t *>(b.constData()), (size_t)b.size(), (size_t)at) - 12;
			if (at == from)
				break;
		}
	} else if (b.startsWith("RIFF")) {
		for (at = 12; at + 8 <= b.size();) {
			const quint32 n = (uchar)b[at + 4] | (uchar)b[at + 5] << 8 | (uchar)b[at + 6] << 16 | (quint32)(uchar)b[at + 7] << 24;

			out.push_back(b.mid(from, at - from));
			from = at;
			at += 8 + (qsizetype)qMin(n + (n & 1u), (quint32)(b.size() - at));
		}
	} else {
		for (at = 13; at < b.size(); at++)
			if (b[at] == ',' || b[at] == '!' || b[at] == ';') {
				out.push_back(b.mid(from, at - from));
				from = at;
				at += 9;
			}
	}
	out.push_back(b.mid(from));
	return out;
}

static QByteArray together(const parts_t &p)
{
	QByteArray out;

	for (const QByteArray &one : p)
		out += one;
	return out;
}

/* A PNG'S CHECKS and a WebP's length made true again, or it is let go for those. */
static QByteArray mended(QByteArray b)
{
	if (b.startsWith("\x89PNG")) {
		QByteArray out = b.left(8);

		for (qsizetype at = 8; at + 12 <= b.size();) {
			const size_t n = fzn_png_chunk(reinterpret_cast<const uint8_t *>(b.constData()), (size_t)b.size(), (size_t)at);

			if (!n)
				return out + b.mid(at);
			out += fzn_test_chunk(b.constData() + at + 4, b.mid(at + 8, (qsizetype)n - 12));
			at += (qsizetype)n;
		}
		return out;
	}
	if (b.startsWith("RIFF") && b.size() > 12)
		for (int k = 0; k < 4; k++)
			b[4 + k] = (char)((quint32)(b.size() - 8) >> (8 * k));
	return b;
}

static QByteArray changed(const std::vector<QByteArray> &seeds, QRandomGenerator &r, qsizetype most)
{
	const auto below = [&r](qsizetype n) { return n > 0 ? (qsizetype)r.bounded((qint64)n) : 0; };
	parts_t p = apart(seeds[(size_t)below((qsizetype)seeds.size())]);

	for (int times = 1 + (int)below(4); times > 0; times--) {
		const size_t at = (size_t)below((qsizetype)p.size()), to = (size_t)below((qsizetype)p.size());
		const auto insert = [&p, to](const QByteArray &b) { p.insert(p.begin() + (qsizetype)to, b); };

		switch (below(12)) {
		case 0: { /* again, and again */
			const qsizetype size = qMax((qsizetype)1, p[at].size());
			insert(p[at].repeated((int)qBound((qsizetype)1, below(most) / size, (qsizetype)20000)));
			break;
		}
		case 1:
			if (p.size() > 2)
				p.erase(p.begin() + (qsizetype)at);
			break;
		case 2:
			qSwap(p[at], p[to]);
			break;
		case 3: { /* a marker, with a length or none, before one part or before all */
			QByteArray odd("\xff", 1);
			odd += (char)(below(3) ? below(256) : 1);
			if (below(2))
				odd += QByteArray("\0", 1) + (char)below(20);
			if (below(2)) {
				for (QByteArray &one : p)
					if (one.startsWith('\xff'))
						one.prepend(odd);
			} else {
				insert(odd);
			}
			break;
		}
		case 4: { /* a chunk of a name of its own, or a known one */
			static const char *const names[] = { "abCd", "tEXt", "zTXt", "iCCP", "IHDR", "IEND", "IDAT", "PLTE", "acTL", "fcTL", "fdAT" };
			const char *name = names[below(11)];
			insert(fzn_test_chunk(name, !strcmp(name, "zTXt")   ? QByteArray("k\0\0", 3) + fzn_test_packed(1 << below(23))
			                            : !strcmp(name, "iCCP") ? QByteArray("k\0\0", 3) + fzn_test_packed(1 << below(23))
			                                                    : QByteArray((int)below(30), '\0')));
			break;
		}
		case 5: /* more packed than is shown */
			insert(fzn_test_chunk("IDAT", fzn_test_packed(1 << below(25))));
			break;
		case 6: { /* a byte, or some */
			if (!p[at].isEmpty())
				for (int n = 1 + (int)below(8); n > 0; n--)
					p[at][below(p[at].size())] = (char)below(256);
			break;
		}
		case 7: { /* another picture's part */
			const parts_t other = apart(seeds[(size_t)below((qsizetype)seeds.size())]);
			insert(other[(size_t)below((qsizetype)other.size())]);
			break;
		}
		case 8:
			p[at].truncate(below(p[at].size() + 1));
			break;
		case 9: /* its size, in a JPEG's frame or a PNG's header */
			if (p[at].size() > 9 && p[at].startsWith('\xff') && ((uchar)p[at][1] & 0xf0) == 0xc0)
				p[at][5 + below(4)] = (char)below(256);
			else if (p[at].size() > 20 && p[at].mid(4, 4) == "IHDR")
				p[at][8 + below(13)] = (char)below(256);
			break;
		case 10: /* a run of parts, over */
			if (at < to) {
				const parts_t run(p.begin() + (qsizetype)at, p.begin() + (qsizetype)to);
				QByteArray one = together(run);
				if (!one.isEmpty())
					insert(one.repeated((int)qBound((qsizetype)1, below(most) / one.size(), (qsizetype)5000)));
			}
			break;
		case 11:
			insert(QByteArray((int)below(2000), (char)below(256)));
			break;
		}
		if (together(p).size() > most)
			break;
	}
	return mended(together(p)).left(most);
}

/* WHAT `ask` TAKES of this thread, the least of three: another program's turn is
 * not it. */
template <class T> static double least(const T &ask, double enough)
{
	double best = 1e9;

	for (int i = 0; i < 3 && best > enough; i++) {
		const double from = cpu_ms();

		ask();
		best = qMin(best, cpu_ms() - from);
	}
	return best;
}

/* THE PICTURE BEING READ, kept as it is where the reading ends the program. */
static const char *reading;
static size_t reading_len;
static char reading_to[512];

static void fell(int sig)
{
	const int fd = open(reading_to, O_WRONLY | O_CREAT | O_TRUNC, 0600);

	if (fd >= 0 && reading)
		(void)!write(fd, reading, reading_len);
	signal(sig, SIG_DFL);
	raise(sig);
}

static void fuzz(double seconds, const QStringList &files)
{
	const quint32 seed = qEnvironmentVariableIsSet("FZN_FUZZ_SEED") ? (quint32)qEnvironmentVariableIntValue("FZN_FUZZ_SEED") : 2196u;
	const QImage small = photograph(256, 128), plain = photograph(700, 500);
	std::vector<QByteArray> seeds = { fzn_test_saved(plain, "JPG"), fzn_test_saved(plain, "JPG", true), fzn_test_saved(small, "PNG"),
		                          fzn_test_saved(small.convertToFormat(QImage::Format_Indexed8), "PNG"), gif_long(300, 200, 340),
		                          fzn_test_saved(small, "WEBP"), fzn_test_scans(small, 20000) },
	                        tiles = { fzn_test_saved(small, "JPG"), fzn_test_saved(photograph(120, 60), "JPG", true),
		                          fzn_test_saved(photograph(100, 40), "PNG"), fzn_test_long_rows(98432) };
	QRandomGenerator r(seed);
	QElapsedTimer t;
	qint64 done = 0, drawn = 0;
	double worst = 0.0, worst_call = 0.0;
#if defined(__SANITIZE_ADDRESS__)
	const double slower = 12.0;
#else
	const double slower = 1.0;
#endif

	for (const QString &name : files) {
		QFile f(name);

		if (f.open(QIODevice::ReadOnly) && f.size() < 3 * 1024 * 1024)
			seeds.push_back(f.readAll());
	}
	for (auto *set : { &seeds, &tiles })
		set->erase(std::remove_if(set->begin(), set->end(), [](const QByteArray &b) { return b.isEmpty(); }), set->end());
	const auto kept = [&](const char *what, const QByteArray &b, double ms) {
		const QString dir = qEnvironmentVariable("FZN_FUZZ_OUT");

		failures++;
		printf("  FAIL picture_load_test.cpp: %s %lld of seed %u: %.0f ms of this thread\n", what, (long long)done, seed, ms);
		if (!dir.isEmpty()) {
			QFile f(QStringLiteral("%1/%2_%3_%4").arg(dir, QLatin1String(what)).arg(seed).arg(done));
			if (f.open(QIODevice::WriteOnly))
				f.write(b);
		}
	};
	/* THE READERS' OWN WORDS, one for each, are let go. */
	const int words = dup(2), away = open(qEnvironmentVariable("FZN_FUZZ_WORDS", "/dev/null").toLocal8Bit().constData(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
	fflush(stderr);
	(void)dup2(away, 2);
	snprintf(reading_to, sizeof(reading_to), "%s/fell", qEnvironmentVariable("FZN_FUZZ_OUT", "/nonexistent").toLocal8Bit().constData());
	for (int sig : { SIGABRT, SIGSEGV, SIGFPE, SIGILL, SIGBUS })
		signal(sig, fell);
	t.start();
	while ((double)t.elapsed() < seconds * 1000.0 && failures < 20) {
		const bool call = done++ % 2;
		const QByteArray b = changed(call ? tiles : seeds, r, call ? 8160 : 2 * 1024 * 1024);

		reading = b.constData();
		reading_len = (size_t)b.size();

		if (call) {
			/* EIGHT KILOBYTES, ten times a second or more. */
			bool some = false;
			const double most = 12.0 * slower;
			const double ms = least([&]() {
				some = tile(b) || !fzn_video_decode(reinterpret_cast<const uint8_t *>(b.constData()), (size_t)b.size()).isNull();
			}, most);
			drawn += some;
			worst_call = qMax(worst_call, ms);
			if (ms > most)
				kept("call", b, ms);
			continue;
		}
		fzn_picture_got got;
		QSize size;
		{
			QByteArray head = b;
			QBuffer buf(&head);

			/* A PICTURE'S OWN SIZE is paid for, in as many scans as are let by. */
			const char *format = fzn_picture_format(b);
			buf.open(QIODevice::ReadOnly);
			if (format && strcmp(format, "png"))
				size = QImageReader(&buf, format).size();
			else if (format && b.size() > 24)
				size = QSize((uchar)b[16] << 24 | (uchar)b[17] << 16 | (uchar)b[18] << 8 | (uchar)b[19],
				             (uchar)b[20] << 24 | (uchar)b[21] << 16 | (uchar)b[22] << 8 | (uchar)b[23]);
		}
		const double pixels = size.isValid() ? (double)size.width() * size.height() : 0.0;
		const double most = (250.0 + qMin(pixels * FZN_PICTURE_SCANS_MAX, (double)FZN_PICTURE_SCANNED_MAX) * 5e-6) * slower;
		const double ms = least([&]() { got = read(b); }, most);
		drawn += !got.image.isNull();
		worst = qMax(worst, ms);
		if (ms > most)
			kept("file", b, ms);
	}
	for (int sig : { SIGABRT, SIGSEGV, SIGFPE, SIGILL, SIGBUS })
		signal(sig, SIG_DFL);
	(void)dup2(words, 2);
	close(words);
	close(away);
	checks++;
	printf("gui picture_load_test: %lld pictures changed, %lld of them drawn; the longest %.0f ms, of a call's %.1f ms\n", (long long)done,
	       (long long)drawn, worst, worst_call);
	CHECK(done > 20 && drawn > done / 50, "the fuzzer's pictures are all refused, or it made none");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QGuiApplication app(argc, argv);
	const double seconds = argc > 1 ? atof(argv[1]) : 3.0;

	qInstallMessageHandler([](QtMsgType, const QMessageLogContext &, const QString &) {});
	known();
	honest();
	beside();
	fuzz(seconds, app.arguments().mid(2));
	printf("gui picture_load_test: %d checks, %d failed\n", checks, failures);
	return failures != 0;
}
