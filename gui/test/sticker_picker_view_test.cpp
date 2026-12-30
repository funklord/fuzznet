/*
 * sticker_picker_view_test -- choosing a sticker and keeping packs, on a
 * widget, sec 1141, against a scripted node behind the ask callback: a kept
 * pack as a tab with two stickers, one drawn from the PNG the node renders
 * and one named by its description, and a Lottie one drawn through the
 * vendored thorvg where it is built in (sec 1151); choosing one hands the host its
 * reference; keeping two pack files, one refused, said as "Kept 1 of 2";
 * and a node that does not answer.
 */

#include "../sticker_picker_view.h"
#include "find_keys.h"
#include "shot.h"
#include "packed_picture.h"
#include "../staged_file.h"

#include <QAccessible>
#include <QListWidget>
#include "../sticker_render.h"

#include <QApplication>
#include <QElapsedTimer>
#include <QTemporaryDir>
#include <QTabWidget>
#include <QThread>
#include <QPushButton>
#include <QTimer>
#include <QLineEdit>
#include <QDir>
#include <QFile>
#include <QBuffer>
#include <QImage>

#include <stdio.h>
#include <string.h>

static int checks, failures;

/* Enter in a line edit, as a person presses it. */
static void emit_return(QLineEdit *e) { e->returnPressed(); }

#define CHECK(cond, what)                                                                              \
	do {                                                                                           \
		checks++;                                                                              \
		if (!(cond)) {                                                                         \
			failures++;                                                                    \
			fprintf(stderr, "  FAIL sticker_picker_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                                      \
	} while (0)

#define PACK "5757000000000000000000000000000000000000000000000000000000000001"
#define ACORNS "acac000000000000000000000000000000000000000000000000000000000003"
#define REF "fzn:sticker/" PACK "/0000000000000000000000000000000000000000000000000000000000000002/4096/7"
#define REF8 "fzn:sticker/" PACK "/0000000000000000000000000000000000000000000000000000000000000002/4096/8"

static int silent, let_go, slow_ms, none_recent, art_asked, sound_asked, silent_asked;
/* A SECOND PACK, kept since, listed before the first (sec 2025). */
static int acorns;

/* A LOTTIE STICKER, the smallest that draws: one red square on a layer. */
static const char LOTTIE[] =
        "{\"v\":\"5.7.4\",\"fr\":30,\"ip\":0,\"op\":30,\"w\":100,\"h\":100,\"nm\":\"t\",\"ddd\":0,"
        "\"assets\":[],\"layers\":[{\"ddd\":0,\"ind\":1,\"ty\":4,\"nm\":\"r\",\"sr\":1,"
        "\"ks\":{\"o\":{\"a\":0,\"k\":100},\"r\":{\"a\":0,\"k\":0},\"p\":{\"a\":0,\"k\":[50,50,0]},"
        "\"a\":{\"a\":0,\"k\":[0,0,0]},\"s\":{\"a\":0,\"k\":[100,100,100]}},\"ao\":0,"
        "\"shapes\":[{\"ty\":\"rc\",\"d\":1,\"s\":{\"a\":0,\"k\":[80,80]},\"p\":{\"a\":0,\"k\":[0,0]},"
        "\"r\":{\"a\":0,\"k\":0},\"nm\":\"rect\"},{\"ty\":\"fl\",\"c\":{\"a\":0,\"k\":[1,0,0,1]},"
        "\"o\":{\"a\":0,\"k\":100},\"r\":1,\"nm\":\"fill\"}],\"ip\":0,\"op\":30,\"st\":0,\"bm\":0}]}";

/* What a staged pick held when the node read it (sec 1532). */
static char staged_read[64];

static void read_staged(const char *path)
{
	FILE *f = fopen(path, "rb");
	size_t n = 0;

	staged_read[0] = '\0';
	if (f) {
		n = fread(staged_read, 1, sizeof staged_read - 1, f);
		staged_read[n] = '\0';
		fclose(f);
	}
}

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	static const char DRAW[] = "get sticker " PACK " 7 thumb ";
	static const char DRAW_LOTTIE[] = "get sticker " PACK " 9 thumb ";
	(void)ctx;
	if (silent)
		return 0;
	/* SEVEN HUNDRED PACKS, ten to a page, each empty (sec 2184). */
	if (acorns == 3 && !strncmp(line, "list sticker ", 13) && strlen(line) < 20) {
		const int from = atoi(line + 13);
		size_t n = (size_t)snprintf(reply, cap, "ok 700 %d", from);

		for (int i = from; i < 700 && i < from + 10; i++)
			n += (size_t)snprintf(reply + n, cap - n, " %016x%048d,4096,p%d,1,user", i + 1, 0, i);
		return n + (size_t)snprintf(reply + n, cap - n, "\n");
	}
	if (acorns == 3 && !strncmp(line, "list sticker 0000", 17))
		return (size_t)snprintf(reply, cap, "ok 0 0\n");
	if (acorns && !strcmp(line, "list sticker 0"))
		return (size_t)snprintf(reply, cap, "ok 2 0 " ACORNS ",4096,%s,1,user " PACK ",4096,waves,1,user\n",
		                        acorns > 1 ? "rock%20%26%20roll" : "acorns");
	if (!strcmp(line, "list sticker " ACORNS " 0"))
		return (size_t)snprintf(reply, cap, "ok 0 0\n");
	if (!strcmp(line, "list sticker 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 " PACK ",4096,waves,1,user\n");
	/* SENT LATELY, sec 1317: thumbs up, then waving, then one of a pack
	 * not kept here. */
	if (!strcmp(line, "list sticker recent") && none_recent)
		return (size_t)snprintf(reply, cap, "ok 0 0\n");
	if (!strcmp(line, "list sticker recent"))
		return (size_t)snprintf(reply, cap,
		                        "ok 3 0 " PACK ",8,thumbs%%20up " PACK ",7,waving %064d,3,elsewhere\n", 0);
	if (!strcmp(line, "list sticker " PACK " 0"))
		return (size_t)snprintf(reply, cap, "ok 3 0 7,1,1,waving 8,1,0,thumbs%%20up,12 9,1,4,dancing\n");
	/* STICKER 9 IS A LOTTIE: its JSON written where asked, format 1. */
	if (!strncmp(line, DRAW_LOTTIE, sizeof DRAW_LOTTIE - 1)) {
		FILE *f = fopen(line + sizeof DRAW_LOTTIE - 1, "wbx");
		if (!f || fwrite(LOTTIE, 1, sizeof LOTTIE - 1, f) != sizeof LOTTIE - 1) {
			if (f)
				fclose(f);
			return (size_t)snprintf(reply, cap, "error could not write\n");
		}
		fclose(f);
		return (size_t)snprintf(reply, cap, "ok 1 100 100\n");
	}
	/* STICKER 7 IS DRAWN: a PNG written where asked. 8 HAS NO ART. */
	if (!strncmp(line, DRAW, sizeof DRAW - 1)) {
		QImage one(1, 1, QImage::Format_ARGB32);
		art_asked++;
		QThread::msleep((unsigned long)slow_ms);
		one.fill(Qt::red);
		if (!one.save(QString::fromUtf8(line + sizeof DRAW - 1), "PNG"))
			return (size_t)snprintf(reply, cap, "error could not write\n");
		return (size_t)snprintf(reply, cap, "ok 4 1 1\n");
	}
	/* STICKER 7 HAS A SOUND (flag 1): its bytes written where asked. */
	if (!strncmp(line, "get sticker " PACK " 7 sound ", 12 + 64 + 9)) {
		FILE *f = fopen(line + 12 + 64 + 9, "wbx");
		sound_asked++;
		if (!f || fwrite("RIFF", 1, 4, f) != 4) {
			if (f)
				fclose(f);
			return (size_t)snprintf(reply, cap, "error could not write\n");
		}
		fclose(f);
		return (size_t)snprintf(reply, cap, "ok 4\n");
	}
	/* STICKER 8 HAS NO SOUND, and is never asked for one. */
	if (!strncmp(line, "get sticker " PACK " 8 sound ", 12 + 64 + 9)) {
		silent_asked++;
		return (size_t)snprintf(reply, cap, "error no sound\n");
	}
	if (!strncmp(line, "get sticker " PACK " 8 thumb ", 12 + 64 + 9))
		return (size_t)snprintf(reply, cap, "error no art\n");
	if (!strcmp(line, "get sticker " PACK " 7"))
		return (size_t)snprintf(reply, cap, "ok " REF "\n");
	/* STICKER 8 HAS A BOX OF TWELVE: its reference with words, or without
	 * (sec 1296). */
	if (!strcmp(line, "get sticker " PACK " 8 text hi%20there"))
		return (size_t)snprintf(reply, cap, "ok " REF8 ":hi%%20there\n");
	if (!strcmp(line, "get sticker " PACK " 8"))
		return (size_t)snprintf(reply, cap, "ok " REF8 "\n");
	/* KEEPING: a pack file put as a pack and kept, the other refused
	 * (`put sticker PATH`, sec 1278). */
	/* FINDING: "thumbs" fits sticker 8, nothing fits "zebra" (sec 1298). */
	if (!strcmp(line, "list sticker match thumbs"))
		return (size_t)snprintf(reply, cap, "ok 1 0 " PACK ",8,150,thumbs%%20up\n");
	if (!strncmp(line, "list sticker match ", 19))
		return (size_t)snprintf(reply, cap, "ok 0 0\n");
	/* LETTING THE PACK GO, sec 1298. */
	if (!strcmp(line, "remove sticker " PACK)) {
		let_go++;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	/* A PHONE'S PICKED PACK, staged (sec 1532): the copy read. */
	if (!strncmp(line, "put sticker ", 12) && strstr(line, "/pack-")) {
		read_staged(line + 12);
		return (size_t)snprintf(reply, cap, "ok " PACK "\n");
	}
	if (!strcmp(line, "put sticker /tmp/fzn-good.fzs"))
		return (size_t)snprintf(reply, cap, "ok " PACK "\n");
	if (!strcmp(line, "put sticker /tmp/fzn-bad.fzs"))
		return (size_t)snprintf(reply, cap, "error not a sticker pack\n");
	/* THE PACK SAVED AS A FILE (sec 1562): the blob whole here, then
	 * written where asked, as the node writes it. */
	if (!strcmp(line, "get file " PACK))
		return (size_t)snprintf(reply, cap, "ok 1 1 10 whole private 0\n");
	if (!strncmp(line, "get file " PACK, 9 + 64) && strlen(line) > 9 + 145) {
		/* A NEW FILE ONLY, as node/files.c opens it (O_EXCL, sec 1569). */
		FILE *f = fopen(line + 9 + 145, "wx");
		if (!f)
			return (size_t)snprintf(reply, cap, "error cannot write there\n");
		fputs("pack bytes", f);
		fclose(f);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	return (size_t)snprintf(reply, cap, "error no such thing\n");
}

/* THE ORIGINAL TEST SET DRAWS, fuzznet sec 1277: each of its twelve
 * Lottie files, read from the tree, drawn by thorvg at 256 pixels at its
 * start and its middle -- some paint inside the frame, and the two not the
 * same, so the art moves. FZN_TEST_SET_PNG names a directory to save each
 * drawing in, for a person to look at. */
/* AN APNG BY HAND, sec 1322: two 4x4 frames, red then green, the first
 * the default image -- each frame's IDAT taken from a PNG Qt writes, the
 * chunks around them written here, CRCs and all. */
static uint32_t crc_of(const QByteArray &type_and_data)
{
	uint32_t c = 0xffffffffu;
	for (char ch : type_and_data) {
		c ^= (uint8_t)ch;
		for (int b = 0; b < 8; b++)
			c = (c & 1u) ? 0xedb88320u ^ (c >> 1) : c >> 1;
	}
	return c ^ 0xffffffffu;
}

static void be32(QByteArray &out, uint32_t v)
{
	out.append((char)(v >> 24)).append((char)(v >> 16)).append((char)(v >> 8)).append((char)v);
}

static void chunk(QByteArray &out, const char *type, const QByteArray &data)
{
	QByteArray td = QByteArray(type, 4) + data;
	be32(out, (uint32_t)data.size());
	out.append(td);
	be32(out, crc_of(td));
}

/* A PNG's IDAT data and IHDR, of a 4x4 image of one colour. */
static void png_of(Qt::GlobalColor colour, QByteArray *ihdr, QByteArray *idat)
{
	QImage img(4, 4, QImage::Format_ARGB32);
	QByteArray png;
	QBuffer buf(&png);
	int at = 8;

	img.fill(colour);
	buf.open(QIODevice::WriteOnly);
	img.save(&buf, "PNG");
	while (at + 12 <= png.size()) {
		const uint32_t n = (uint32_t)(uint8_t)png[at] << 24 | (uint32_t)(uint8_t)png[at + 1] << 16
		                   | (uint32_t)(uint8_t)png[at + 2] << 8 | (uint8_t)png[at + 3];
		const QByteArray type = png.mid(at + 4, 4), data = png.mid(at + 8, (int)n);
		if (type == "IHDR")
			*ihdr = data;
		else if (type == "IDAT")
			idat->append(data);
		at += 12 + (int)n;
	}
}

static void fctl(QByteArray &out, uint32_t seq)
{
	QByteArray d;
	be32(d, seq);
	be32(d, 4);
	be32(d, 4);
	be32(d, 0);
	be32(d, 0);
	d.append((char)0).append((char)1).append((char)0).append((char)10); /* 1/10 s */
	d.append((char)0).append((char)0);                                   /* dispose none, blend source */
	chunk(out, "fcTL", d);
}

static void test_an_apng_plays(void)
{
	QByteArray ihdr, red, green, apng("\x89PNG\r\n\x1a\n", 8), actl, fdat;
	QByteArray still_ihdr, still_idat, still("\x89PNG\r\n\x1a\n", 8);
	QImage first, last;

	png_of(Qt::red, &ihdr, &red);
	png_of(Qt::green, &ihdr, &green);
	chunk(apng, "IHDR", ihdr);
	be32(actl, 2);
	be32(actl, 0);
	chunk(apng, "acTL", actl);
	fctl(apng, 0);
	chunk(apng, "IDAT", red);
	fctl(apng, 1);
	be32(fdat, 2);
	fdat.append(green);
	chunk(apng, "fdAT", fdat);
	chunk(apng, "IEND", QByteArray());
	CHECK(fzn_sticker_render_frames((const uint8_t *)apng.constData(), (size_t)apng.size(), FZN_STICKER_APNG) == 2,
	      "an APNG of two frames was not counted as two");
	first = fzn_sticker_render_art((const uint8_t *)apng.constData(), (size_t)apng.size(), FZN_STICKER_APNG,
	                               QSize(4, 4), 0.0f)
	                .pixmap.toImage();
	last = fzn_sticker_render_art((const uint8_t *)apng.constData(), (size_t)apng.size(), FZN_STICKER_APNG,
	                              QSize(4, 4), 0.9f)
	               .pixmap.toImage();
	CHECK(!first.isNull() && first.pixelColor(2, 2) == QColor(Qt::red), "an APNG's first frame was not drawn");
	CHECK(!last.isNull() && last.pixelColor(2, 2) == QColor(Qt::green), "an APNG's last frame was not drawn");
	/* A STILL is one frame, drawn the same wherever asked. */
	png_of(Qt::red, &still_ihdr, &still_idat);
	chunk(still, "IHDR", still_ihdr);
	chunk(still, "IDAT", still_idat);
	chunk(still, "IEND", QByteArray());
	CHECK(fzn_sticker_render_frames((const uint8_t *)still.constData(), (size_t)still.size(), FZN_STICKER_APNG) == 1
	              && fzn_sticker_render_art((const uint8_t *)still.constData(), (size_t)still.size(), FZN_STICKER_APNG,
	                                        QSize(4, 4), 0.9f)
	                                 .pixmap.toImage()
	                                 .pixelColor(2, 2)
	                         == QColor(Qt::red),
	      "a still was counted as moving, or drawn differently further in");
}

/* A CANVAS TOO LARGE, sec 1446: a raster wider or taller than 1024 pixels is
 * refused from its header, before it is decoded, and says so; 1024 is drawn.
 * 256 KiB of PNG holds a flat 8000-pixel canvas, half a gigabyte decoded. */
static QByteArray png_sized(int w, int h)
{
	QImage img(w, h, QImage::Format_ARGB32);
	QByteArray png;
	QBuffer buf(&png);

	img.fill(Qt::red);
	buf.open(QIODevice::WriteOnly);
	img.save(&buf, "PNG");
	return png;
}

static void test_a_canvas_too_large(void)
{
	const QByteArray wide = png_sized(1025, 4), tall = png_sized(4, 1025), edge = png_sized(1024, 4);
	const fzn_sticker_render_result r =
	        fzn_sticker_render_art((const uint8_t *)wide.constData(), (size_t)wide.size(), FZN_STICKER_PNG, QSize(64, 64));

	CHECK(r.pixmap.isNull() && r.unavailable_reason.contains(QStringLiteral("too large")),
	      "a raster 1025 pixels wide was drawn, or refused without saying why");
	CHECK(fzn_sticker_render_art((const uint8_t *)tall.constData(), (size_t)tall.size(), FZN_STICKER_PNG,
	                             QSize(64, 64))
	              .pixmap.isNull()
	              && fzn_sticker_render_frames((const uint8_t *)tall.constData(), (size_t)tall.size(),
	                                           FZN_STICKER_PNG)
	                         == 0,
	      "a raster 1025 pixels tall was drawn or counted");
	CHECK(!fzn_sticker_render_art((const uint8_t *)edge.constData(), (size_t)edge.size(), FZN_STICKER_PNG,
	                              QSize(64, 64))
	               .pixmap.isNull(),
	      "a raster 1024 pixels wide was not drawn");
}

/* AN APNG MANGLED, sec 1445: sticker art is a contact's bytes, and the
 * composer reads lengths, sizes and offsets from them. A twenty-frame APNG
 * with bytes overwritten, cut short or grown, each drawn at three points of
 * a loop and counted: nothing may crash or read past it -- which `sancheck`
 * turns into a failure -- and every draw returns. Seeded, so a failure
 * repeats. */
static QByteArray apng_of(uint32_t frames)
{
	QByteArray ihdr, red, green, apng("\x89PNG\r\n\x1a\n", 8), actl;
	uint32_t seq = 0;

	png_of(Qt::red, &ihdr, &red);
	png_of(Qt::green, &ihdr, &green);
	chunk(apng, "IHDR", ihdr);
	be32(actl, frames);
	be32(actl, 0);
	chunk(apng, "acTL", actl);
	for (uint32_t i = 0; i < frames; i++) {
		QByteArray fdat;
		fctl(apng, seq++);
		if (i == 0) {
			chunk(apng, "IDAT", red);
			continue;
		}
		be32(fdat, seq++);
		fdat.append(i % 2u ? green : red);
		chunk(apng, "fdAT", fdat);
	}
	chunk(apng, "IEND", QByteArray());
	return apng;
}

/* WHAT IS PACKED BESIDE A STICKER'S PICTURE, sec 2182: a contact's pack may have
 * a thousand texts of 8 MB in 256 KiB. Drawn and counted in less than a
 * quarter of what Qt takes over the same bytes, which unpacks them. */
static void test_a_packed_sticker(void)
{
	const QByteArray png = fzn_test_with(png_sized(256, 128), fzn_test_text(7900000), 8);
	QByteArray moving = apng_of(4);
	const auto art = [](const QByteArray &b, float at) {
		return !fzn_sticker_render_art((const uint8_t *)b.constData(), (size_t)b.size(), FZN_STICKER_PNG, QSize(64, 64), at)
		                .pixmap.isNull();
	};
	QElapsedTimer t;

	t.start();
	CHECK(!QImage::fromData(png).isNull(), "fixture: no sticker with texts in it");
	const qint64 qt = t.restart();
	CHECK(art(png, 0.0f) && fzn_sticker_render_frames((const uint8_t *)png.constData(), (size_t)png.size(), FZN_STICKER_PNG) == 1,
	      "a sticker with a text in it was not drawn");
	const qint64 still = t.elapsed();
	CHECK(still * 4 < qt, "a sticker's texts were unpacked");
	moving = fzn_test_with(moving, fzn_test_text(7900000), 8);
	t.restart();
	CHECK(art(moving, 0.0f) && art(moving, 0.6f), "a moving sticker with a text in it was not drawn");
	CHECK(t.elapsed() * 4 < qt, "a moving sticker's texts were unpacked, for each frame");
	const QByteArray rows = fzn_test_long_rows(7900000);
	CHECK(!art(rows, 0.0f), "a sticker that packs more than it shows was unpacked");
	if (still * 4 >= qt)
		fprintf(stderr, "  %lld ms, Qt %lld\n", (long long)still, (long long)qt);
}

static void test_a_mangled_apng(void)
{
	const QByteArray whole = apng_of(20u);
	uint64_t rng = 0x1445u;
	int drawn = 0, cases = 0;

	for (int c = 0; c < 3000; c++, cases++) {
		QByteArray b = whole;
		rng ^= rng << 13, rng ^= rng >> 7, rng ^= rng << 17;
		const int at = 8 + (int)(rng % (uint64_t)(b.size() - 8));
		switch ((rng >> 32) % 4u) {
		case 0: /* a byte */
			b[at] = (char)(rng >> 40);
			break;
		case 1: /* a length or a field, four bytes */
			for (int k = 0; k < 4 && at + k < b.size(); k++)
				b[at + k] = (char)(rng >> (40 + 8 * (k % 3)));
			break;
		case 2: /* cut short */
			b.truncate(at);
			break;
		default: /* grown by what follows */
			b.insert(at, b.mid(at, 64));
			break;
		}
		for (float p : { 0.0f, 0.5f, 0.97f })
			if (!fzn_sticker_render_art((const uint8_t *)b.constData(), (size_t)b.size(), FZN_STICKER_APNG,
			                            QSize(4, 4), p)
			             .pixmap.isNull())
				drawn++;
		(void)fzn_sticker_render_frames((const uint8_t *)b.constData(), (size_t)b.size(), FZN_STICKER_APNG);
	}
	CHECK(drawn > 0, "no mangled APNG drew at all, so none reached the composer");
	printf("  %d mangled APNGs, %d draws of 3 each returned a picture\n", cases, drawn);
}

/* PLAYED ON, NOT COMPOSED AGAIN, sec 1445: twenty frames, red and green by
 * turns, asked for at each 40 ms tick of two 2 s loops, as a pop-up plays
 * one. Each ask composed frames 0..N again, about 500 decodes here and a
 * quarter second a tick for a large sticker; played on from the last ask, a
 * loop is its twenty, and each frame is still the one asked for. */
static void test_an_apng_plays_on(void)
{
	const uint32_t frames = 20u;
	const QByteArray apng = apng_of(frames);
	unsigned long before, decoded;
	int wrong = 0;

	before = fzn_sticker_render_decodes();
	for (int loop = 0; loop < 2; loop++)
		for (int tick = 0; tick < 50; tick++) {
			const float progress = (float)tick / 50.0f;
			const size_t at = (size_t)(progress * (float)frames);
			const QImage img = fzn_sticker_render_art((const uint8_t *)apng.constData(), (size_t)apng.size(),
			                                          FZN_STICKER_APNG, QSize(4, 4), progress)
			                           .pixmap.toImage();
			if (img.isNull() || img.pixelColor(2, 2) != QColor(at % 2u ? Qt::green : Qt::red))
				wrong++;
		}
	decoded = fzn_sticker_render_decodes() - before;
	CHECK(wrong == 0, "a frame played on was not the one asked for");
	CHECK(decoded <= 3u * frames, "two loops decoded every earlier frame again at each tick");
	printf("  two loops of %u frames: %lu decodes\n", (unsigned)frames, decoded);
}

static void test_the_test_set_draws(void)
{
	const QDir art(QStringLiteral("sticker/fixture/test-set/art"));
	const QStringList files = art.entryList({ QStringLiteral("*.json") }, QDir::Files, QDir::Name);
	const QByteArray save = qgetenv("FZN_TEST_SET_PNG");
	int drawn = 0, moving = 0;

	for (const QString &name : files) {
		QFile f(art.filePath(name));
		if (!f.open(QIODevice::ReadOnly))
			continue;
		const QByteArray json = f.readAll();
		QImage at[2];
		for (int k = 0; k < 2; k++)
			at[k] = fzn_sticker_render_art((const uint8_t *)json.constData(), (size_t)json.size(), 1, QSize(256, 256),
			                               k ? 0.5f : 0.0f)
			                .pixmap.toImage();
		bool painted = false;
		for (int y = 0; !at[0].isNull() && y < at[0].height() && !painted; y += 4)
			for (int x = 0; x < at[0].width() && !painted; x += 4)
				painted = qAlpha(at[0].pixel(x, y)) > 0;
		drawn += painted;
		moving += !at[0].isNull() && at[0] != at[1];
		if (!save.isEmpty() && !at[0].isNull())
			at[0].save(QString::fromLocal8Bit(save) + QLatin1Char('/') + name + QStringLiteral(".png"), "PNG");
	}
	CHECK(files.size() == 12 && drawn == 12, "the test set's twelve stickers did not all draw");
	CHECK(moving == 12, "a sticker of the test set did not move");
}

/* THE PICTURES STILL TO COME, waited for no longer than ten seconds. */
static void drawn_all(fzn_sticker_picker_view &v)
{
	QElapsedTimer t;

	t.start();
	while (v.drawing() && t.elapsed() < 10000)
		QCoreApplication::processEvents(QEventLoop::WaitForMoreEvents | QEventLoop::AllEvents, 50);
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_sticker_picker_view v(node, nullptr);
	QString picked;

	test_the_test_set_draws();
	test_an_apng_plays();
	test_an_apng_plays_on();
	test_a_mangled_apng();
	test_a_canvas_too_large();
	test_a_packed_sticker();

	v.on_pick([&picked](const QString &ref) { picked = ref; });
#ifdef FZN_THORVG_ON
	const char *dancing = "  dancing [drawn]";
#else
	const char *dancing = "  dancing";
#endif
	/* DRAWN WHEN ITS TAB IS SHOWN (sec 1547): the one pack's is here; looked at again, or shown again, its
	 * art is asked no more. (One pack here: a second staying undrawn
	 * while not shown is not this fixture's to show.) */
	CHECK(v.refresh(), "fixture: the picker refreshed");
	if (auto *tabs = v.findChild<QTabWidget *>())
		tabs->setCurrentIndex(tabs->count() - 1); /* past Recent, sec 2199 */
	drawn_all(v);
	{
		const int asked = art_asked;
		QTabWidget *tabs = v.findChild<QTabWidget *>();
		if (tabs)
			tabs->setCurrentIndex(tabs->currentIndex());
		CHECK(v.draw_shown() == 0 && art_asked == asked, "a pack's art was asked again once drawn");
	}
	drawn_all(v);
	/* READ AGAIN by the host, sec 2199: the rows are new, and no picture is asked
	 * for that was drawn before. */
	{
		const int asked = art_asked;

		CHECK(v.refresh() && art_asked == asked && v.shown().value(1) == "  waving [drawn]", "a refresh asked for a picture again");
		drawn_all(v);
	}
	/* A NODE SLOW TO ANSWER, sec 2199: the window waits for one picture, and the
	 * rest come from the event loop. */
	{
		fzn_sticker_picker_view slow(node, nullptr);

		none_recent = 1;
		slow_ms = 120;
		CHECK(slow.refresh() && slow.drawing() && slow.shown() == QStringList({ "waves", "  waving [drawn]", "  thumbs up", "  dancing" }),
		      "every picture of the pack was waited for in one go");
		slow_ms = 0;
		none_recent = 0;
		drawn_all(slow);
		CHECK(slow.shown().value(3) == dancing, "the rest of the pack was not drawn after");
	}
	CHECK(v.shown() == QStringList({ "waves", "  waving [drawn]", "  thumbs up", dancing }),
	      "the pack was not a tab with its stickers, the drawn ones drawn and the other named");
	CHECK(v.pick(0, 0) && picked == REF, "choosing a sticker did not hand over its reference");
	CHECK(!v.pick(0, 5), "a sticker that is not there was chosen");
	/* A SCREEN READER PICKS ONE, sec 1423: TalkBack's double tap is the row's
	 * accessible toggle, which only selects, and is the one gesture it has
	 * -- so the toggle sends, as activation does. */
	{
		QListWidget *pack = nullptr;

		for (QListWidget *l : v.findChildren<QListWidget *>())
			if (l->property("pack").isValid() && l->property("pack").toInt() == 0)
				pack = l;
		QAccessibleInterface *view = pack ? QAccessible::queryAccessibleInterface(pack) : nullptr;
		QAccessibleTableInterface *table = view ? view->tableInterface() : nullptr;
		QAccessibleInterface *cell = table ? table->cellAt(0, 0) : nullptr;
		QAccessibleActionInterface *act = cell ? cell->actionInterface() : nullptr;

		picked.clear();
		if (pack)
			pack->clearSelection();
		if (act)
			act->doAction(QAccessibleActionInterface::toggleAction());
		QCoreApplication::processEvents();
		CHECK(act && picked == REF, "a sticker toggled as a screen reader toggles it was not sent");
	}
	/* THE RECENT TAB, sec 1317: what was sent lately, newest first, each as
	 * its pack's tab shows it; one of a pack not kept here left out; chosen
	 * as its tab's would be; pack numbers not moved by it. */
	CHECK(v.recent() == QStringList({ "thumbs up", "waving" }), "the stickers sent lately were not a Recent tab");
	picked.clear();
	CHECK(v.pick_recent(1) && picked == REF, "a recent sticker was not chosen as its pack's would be");
	/* A STICKER WITH A BOX ASKS FOR ITS WORDS, sec 1296: given, they ride
	 * its reference; called off, nothing is chosen; left empty, it goes as
	 * drawn. */
	{
		QString asked_about, give = QStringLiteral("hi there");
		int asked_limit = 0;
		bool go = true;

		v.on_words([&](const QString &description, int limit, QString *words) {
			asked_about = description;
			asked_limit = limit;
			*words = give;
			return go;
		});
		picked.clear();
		CHECK(v.pick(0, 1) && asked_about == "thumbs up" && asked_limit == 12 && picked == REF8 ":hi%20there",
		      "a sticker with a box did not ask for its words, or did not send them");
		picked.clear();
		CHECK(v.pick(0, 0) && picked == REF && asked_limit == 12, "a sticker with no box asked for words");
		go = false;
		picked.clear();
		CHECK(!v.pick(0, 1) && picked.isEmpty(), "a choice called off at its words was sent");
		go = true;
		give.clear();
		CHECK(v.pick(0, 1) && picked == REF8, "a sticker left without words was not sent as drawn");
	}

	/* A STICKER'S SOUND WHEN TOUCHED, sec 1314: heard where its pack gives
	 * it one, written once across two touches; one without, nothing; no
	 * player, nothing fetched. */
	{
		QStringList played;

		CHECK(!v.touch(0, 0) && !sound_asked, "a sound was fetched with no player to hand it to");
		v.on_sound([&played](const QString &path) { played << path; });
		CHECK(v.touch(0, 0) && v.touch(0, 0) && played.size() == 2 && played[0] == played[1]
		              && QFile(played[0]).size() == 4 && sound_asked == 1,
		      "a sticker with a sound was not played, or was written again");
		CHECK(!v.touch(0, 1) && played.size() == 2 && !silent_asked,
		      "a sticker with no sound was asked for one, or played one");
	}
	/* A TOUCHED STICKER THAT MOVES PLAYS, sec 1322; a still does not. The
	 * sound check's player held a list gone with its block. */
	v.on_sound(nullptr);
	(void)v.touch(0, 0);
	CHECK(!v.playing(), "a still sticker touched played");
#ifdef FZN_THORVG_ON
	(void)v.touch(0, 2);
	CHECK(v.playing(), "a touched Lottie sticker did not play");
	v.refresh();
	CHECK(!v.playing(), "a sticker played on after its tab was built again");
#endif

	/* ONE CLICK SENDS, by the host's word (sec 1544): off, a click picks
	 * nothing; on, a click picks the sticker. */
	{
		QTabWidget *tabs = v.findChild<QTabWidget *>();
		const int at = tabs && tabs->tabText(0) == "Recent" ? 1 : 0;
		QListWidget *pack = tabs ? qobject_cast<QListWidget *>(tabs->widget(at)) : nullptr;
		v.on_words([](const QString &, int, QString *words) {
			*words = QStringLiteral("hi there");
			return true;
		});
		picked.clear();
		if (pack && pack->item(0))
			pack->itemClicked(pack->item(0));
		const bool quiet = picked.isEmpty();
		v.set_click_sends(true);
		if (pack && pack->item(0))
			pack->itemClicked(pack->item(0));
		v.set_click_sends(false);
		v.on_words(nullptr);
		CHECK(pack && pack->item(0) && quiet && !picked.isEmpty(),
		      "a click picked with the switch off, or did not with it on");
	}
	/* "ADD STICKER PACKS" HANDED TO THE HOST (sec 1533): its hook called,
	 * and no dialog of the picker's own. */
	{
		int asked = 0;
		QPushButton *add = nullptr;
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Add sticker packs")
				add = b;
		v.on_add_packs([&asked]() { asked++; });
		QTimer::singleShot(200, []() {
			if (QApplication::activeModalWidget())
				QApplication::activeModalWidget()->close();
		});
		if (add)
			add->click();
		v.on_add_packs(nullptr);
		CHECK(add && asked == 1, "adding sticker packs was not handed to the host");
	}
	/* A PHONE'S PICKED PACK (sec 1532): content:... is a plain name here. */
	{
		QTemporaryDir here, cache;
		const QString was = QDir::currentPath();
		const QByteArray cache_was = qgetenv("XDG_CACHE_HOME");

		qputenv("XDG_CACHE_HOME", cache.path().toUtf8());
		QDir::setCurrent(here.path());
		{
			QFile pick(QStringLiteral("content:mine.fzs"));
			(void)pick.open(QIODevice::WriteOnly);
			(void)pick.write("pack bytes");
		}
		CHECK(v.keep_files({ "content:mine.fzs" }) && !strcmp(staged_read, "pack bytes")
		              && v.status().startsWith("Kept 1 of 1."),
		      "a picked content:// pack was not staged for the node and kept");
		CHECK(QDir(cache.path()).entryList(QDir::Files).isEmpty(), "a staged pack was left in the cache");
		QDir::setCurrent(was);
		if (cache_was.isNull())
			qunsetenv("XDG_CACHE_HOME");
		else
			qputenv("XDG_CACHE_HOME", cache_was);
	}
	QStringList logged;
	v.on_log([&logged](const QString &line) { logged << line; });
	CHECK(!v.keep_files({ "/tmp/fzn-good.fzs", "/tmp/fzn-bad.fzs" })
	              && v.status().startsWith("Kept 1 of 2.") && v.status().contains("fzn-bad.fzs: not a sticker pack"),
	      "keeping two packs, one refused, was not said with why");
	/* EACH REFUSED FILE A LINE, then the summary (sec 1567). */
	CHECK(logged.size() >= 2 && logged.contains(QStringLiteral("fzn-bad.fzs: not a sticker pack"))
	              && logged.last().startsWith("Kept 1 of 2."),
	      "a batch's refused file and its summary were not told the host's log");
	v.on_log(nullptr);

	/* FINDING A STICKER, sec 1298: found by its words, shown as its tab
	 * shows it, chosen with its box asking for words; none said; cleared,
	 * the tabs again. */
	{
		const int asked_art = art_asked;

		v.set_find(QStringLiteral("thumbs"));
		CHECK(v.found() == QStringList({ "thumbs up" }) && art_asked == asked_art,
		      "a sticker was not found by its words, or its art was asked again");
		v.on_words([](const QString &, int, QString *words) {
			*words = QStringLiteral("hi there");
			return true;
		});
		picked.clear();
		CHECK(v.pick_found(0) && picked == REF8 ":hi%20there", "a sticker found was not chosen as its tab's would be");
		/* NO HOST HOOK: THE WORDS ASKED ON THE PICKER'S OWN ROW (sec 1515),
		 * no dialog -- typed and sent while it waits. */
		v.on_words(nullptr);
		QTimer::singleShot(100, [&v]() {
			for (QLineEdit *e : v.findChildren<QLineEdit *>())
				if (e->accessibleName() == "What the sticker says") {
					e->setText(QStringLiteral("hi there"));
					emit_return(e);
				}
		});
		picked.clear();
		CHECK(v.pick_found(0) && picked == REF8 ":hi%20there",
		      "a sticker's words were not asked on the picker's own row");
		/* ANOTHER CHOSEN WHILE THE FIRST WAITS for its words: that one is sent, once. */
		{
			QStringList sent;
			bool second = false;

			v.on_pick([&sent](const QString &ref) { sent << ref; });
			QTimer::singleShot(100, [&v, &second]() {
				QTimer::singleShot(100, [&v]() {
					for (QLineEdit *e : v.findChildren<QLineEdit *>())
						if (e->accessibleName() == "What the sticker says") {
							e->setText(QStringLiteral("hi there"));
							emit_return(e);
						}
				});
				second = v.pick_found(0);
			});
			CHECK(!v.pick_found(0) && second && sent.size() == 1 && sent.value(0) == REF8 ":hi%20there",
			      "two stickers went with the words of one");
			v.on_pick([&](const QString &ref) { picked = ref; });
		}
		/* THE PICKER GONE WHILE IT WAITS FOR THE WORDS (sec 2182): nothing is
		 * picked, and the program goes on -- it waited for ever, for buttons
		 * that were no more. */
		{
			auto *gone = new fzn_sticker_picker_view(node, nullptr);
			bool of_gone = false;

			gone->on_pick([&of_gone](const QString &) { of_gone = true; });
			(void)gone->refresh();
			gone->set_find(QStringLiteral("thumbs"));
			QTimer::singleShot(100, [&gone]() {
				delete gone;
				gone = nullptr;
			});
			CHECK(!gone->pick_found(0) && !gone && !of_gone, "the picker closed while it asked, a sticker was picked");
		}
		/* HANDED TO THE HOST AS CHOSEN (sec 1536): its pack, id and limit,
		 * nothing picked here and no row of the picker's own. */
		{
			int limit = 0;
			quint64 id = 0;
			v.on_pick_words([&limit, &id](const QByteArray &, quint64 at, int most, const QString &) {
				id = at;
				limit = most;
			});
			picked.clear();
			/* A FAILURE, NOT A HANG: the picker's own row, should it ask,
			 * cancelled. */
			QTimer::singleShot(300, [&v]() {
				for (QPushButton *b : v.findChildren<QPushButton *>())
					if (b->text() == "Cancel" && !b->isHidden())
						b->click();
			});
			CHECK(v.pick_found(0) && picked.isEmpty() && id == 8u && limit > 0,
			      "a sticker that takes words was not handed to the host as chosen");
			v.on_pick_words(nullptr);
		}
		/* PICKED, TOLD (sec 1548): a host's sheet closes. */
		{
			int told = 0;
			v.on_picked([&told]() { told++; });
			v.on_words([](const QString &, int, QString *words) {
				*words = QStringLiteral("hi there");
				return true;
			});
			CHECK(v.pick_found(0) && told == 1, "the host was not told a sticker was picked");
			v.on_words(nullptr);
			v.on_picked(nullptr);
		}
		/* A FINDER'S KEYS, sec 1975: Down in the field goes into what was
		 * found, Return picks the first and says no returnPressed. */
		{
			QLineEdit *find = fzn_test_finder(&v, QStringLiteral("Find a sticker"));
			QListWidget *found = nullptr;
			int returned = 0;

			for (QListWidget *l : v.findChildren<QListWidget *>())
				if (l->accessibleName() == "Stickers found")
					found = l;
			if (find)
				QObject::connect(find, &QLineEdit::returnPressed, [&returned]() { returned++; });
			v.set_find(QStringLiteral("thumbs"));
			if (found)
				found->setCurrentRow(-1);
			fzn_test_press(find, Qt::Key_Down);
			CHECK(find && found && found->currentRow() == 0 && v.focusWidget() == found,
			      "Down in the finder did not go to the first found");
			v.on_words([](const QString &, int, QString *words) {
				*words = QStringLiteral("hi there");
				return true;
			});
			picked.clear();
			fzn_test_press(find, Qt::Key_Return);
			CHECK(picked == REF8 ":hi%20there" && !returned, "Return in the finder did not pick the first found");
			v.on_words(nullptr);
			v.hide();
		}
		v.set_find(QStringLiteral("zebra"));
		CHECK(v.found().isEmpty() && v.status() == "No sticker kept here fits that.", "finding none was not said");
		v.set_find(QString());
		CHECK(v.found().isEmpty(), "clearing the search left stickers found");
	}
	CHECK(!v.forget(4) && !let_go, "a pack that is not there was let go");
	/* SAVED AS A FILE (sec 1562): written where asked, and said. */
	{
		QTemporaryDir dir;
		const QString to = dir.filePath(QStringLiteral("waves.fzs"));
		QFile written(to);
		const bool saved = v.save_pack(0, to);
		CHECK(saved && written.open(QIODevice::ReadOnly) && written.readAll() == "pack bytes"
		              && v.status().startsWith("Saved waves to waves.fzs"),
		      "the pack on show was not saved where asked, and said");
		CHECK(!v.save_pack(4, to), "a pack that is not there was saved");
		/* SAVED AGAIN OVER IT, and through a phone's staging (sec 1569). */
		CHECK(v.save_pack(0, to) && v.status().startsWith("Saved waves"),
		      "a second save over the same file was refused");
		fzn_stage_force(true);
		const QString picked = dir.filePath(QStringLiteral("picked.fzs"));
		const bool staged = v.save_pack(0, picked);
		fzn_stage_force(false);
		QFile out(picked);
		CHECK(staged && out.open(QIODevice::ReadOnly) && out.readAll() == "pack bytes",
		      "a save through a phone's staging was refused or not copied out");
	}
	CHECK(v.minimumSizeHint().width() <= 320, "the picker is wider than a 320 px screen");
	/* THE PACK CHOSEN KEPT ACROSS A REFRESH (sec 1567). */
	if (QTabWidget *tabs = v.findChild<QTabWidget *>()) {
		(void)v.show_pack(QStringLiteral(PACK));
		const bool chosen = tabs->currentWidget()->property("pack").toByteArray() == PACK;
		CHECK(chosen && v.refresh() && tabs->currentWidget()->property("pack").toByteArray() == PACK,
		      "a refresh put the person back on Recent from the pack chosen");
	}
	/* SHOWN BY ITS ROOT (sec 1562), as a search hit names one. */
	if (QTabWidget *tabs = v.findChild<QTabWidget *>()) {
		tabs->setCurrentIndex(0);
		const bool shown = v.show_pack(QStringLiteral(PACK).toUpper());
		CHECK(shown && tabs->currentWidget()->property("pack").toByteArray() == PACK
		              && !v.show_pack(QString(64, QLatin1Char('9'))),
		      "a pack was not shown by its root, or one not kept was");
	}
	/* LET GO ASKED BY PRESSING AGAIN (sec 1515): the first press lets
	 * nothing go, and says how. */
	{
		QPushButton *let = nullptr;
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Let go")
				let = b;
		/* A PACK SHOWN, as a person presses Let go on one: the tab after
		 * Recent, which is no pack. */
		if (QTabWidget *tabs = v.findChild<QTabWidget *>())
			tabs->setCurrentIndex(tabs->tabText(0) == "Recent" ? 1 : 0);
		if (let)
			let->click();
		CHECK(let && !let_go && v.status().startsWith("Press Let go again to let waves go"),
		      "Let go acted on the first press, or did not say to press again");
	}
	/* ARMED FOR WAVES, NOT FOR ITS PLACE, sec 2025: a refresh put acorns
	 * where waves had been, and one press there let acorns go. */
	{
		QPushButton *let = nullptr;
		QTabWidget *tabs = v.findChild<QTabWidget *>();
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Let go")
				let = b;
		acorns = 1;
		CHECK(tabs && let && v.refresh() && v.show_pack(QStringLiteral(ACORNS)), "fixture: acorns kept, before waves");
		if (let)
			let->click();
		CHECK(!let_go && v.status().startsWith("Press Let go again to let acorns go"),
		      "Let go armed for waves let acorns go at one press, once a refresh put acorns in its place");
		/* A PACK'S NAME AS WRITTEN on its tab, sec 2045: Qt took its "&" for
		 * the key choosing the tab, so "rock & roll" was "rock  roll" with a
		 * line under the space, and was read so. */
		acorns = 2;
		{
			QAccessibleInterface *bar = tabs ? QAccessible::queryAccessibleInterface(tabs->tabBar()) : nullptr;
			QString read;

			CHECK(v.refresh(), "fixture: rock & roll kept");
			for (int i = 0; bar && i < bar->childCount(); i++)
				if (bar->child(i) && bar->child(i)->text(QAccessible::Name).startsWith("rock"))
					read = bar->child(i)->text(QAccessible::Name);
			CHECK(read == "rock & roll", "a pack named with \"&\" lost it on its tab");
		}
		/* AND EVERY PACK KEPT HAS ITS TAB: past 64 pages of them the whole
		 * list was refused, and the picker showed none. */
		acorns = 3;
		CHECK(tabs && v.refresh() && tabs->count() == 700 && tabs->tabText(699) == "p699",
		      "seven hundred packs kept were not each a tab");
		acorns = 0;
		CHECK(v.refresh() && v.show_pack(QStringLiteral(PACK)), "fixture: waves alone again");
	}
	CHECK(v.forget(0) && let_go == 1 && v.status() == "Let waves go.", "the pack on show was not let go, and said");

	silent = 1;
	CHECK(!v.refresh() && v.status() == "The node did not answer.", "a silent node was not said so");

	CHECK(0, "deliberate");
	failures--;
	fzn_test_shot(&v, "sticker_picker_view");
	if (failures) {
		fprintf(stderr, "gui sticker_picker_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui sticker_picker_view_test: all %d checks passed\n", checks);
	return 0;
}
