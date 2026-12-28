/*
 * PICTURES THAT UNPACK TO MORE THAN THEY SHOW, sec 2182, as a peer could send
 * them: a PNG with a chunk put in, or with more packed than its rows, and a
 * JPEG with its last scan over and over.
 */
#ifndef FZN_GUI_TEST_PACKED_PICTURE_H
#define FZN_GUI_TEST_PACKED_PICTURE_H

#include <QBuffer>
#include <QByteArray>
#include <QImage>
#include <QImageWriter>

static inline QByteArray fzn_test_be32(quint32 v)
{
	QByteArray out;

	for (int by = 24; by >= 0; by -= 8)
		out.append((char)(v >> by));
	return out;
}

static inline QByteArray fzn_test_chunk(const char *type, const QByteArray &data)
{
	const QByteArray all = QByteArray(type, 4) + data;
	quint32 c = ~0u;

	for (const char b : all) {
		c ^= (uchar)b;
		for (int k = 0; k < 8; k++)
			c = c & 1u ? 0xedb88320u ^ (c >> 1) : c >> 1;
	}
	return fzn_test_be32((quint32)data.size()) + all + fzn_test_be32(~c);
}

static inline QByteArray fzn_test_saved(const QImage &i, const char *format, bool by_steps = false)
{
	QByteArray out;
	QBuffer buf(&out);
	QImageWriter w(&buf, format);

	buf.open(QIODevice::WriteOnly);
	w.setProgressiveScanWrite(by_steps);
	return w.write(i) ? out : QByteArray();
}

/* `size` bytes of one letter, packed as a PNG packs. */
static inline QByteArray fzn_test_packed(int size) { return qCompress(QByteArray(size, 'a'), 9).mid(4); }

/* A TEXT OF `size` BYTES, packed: 8 KB for 7.9 million. */
static inline QByteArray fzn_test_text(int size) { return fzn_test_chunk("zTXt", QByteArray("k\0\0", 3) + fzn_test_packed(size)); }

/* `png` with `chunk` after its first, `times` over. */
static inline QByteArray fzn_test_with(const QByteArray &png, const QByteArray &chunk, int times = 1)
{
	return png.left(33) + chunk.repeated(times) + png.mid(33);
}

/* 256 BY 128, WITH `size` BYTES packed as its rows: its own are 98432. */
static inline QByteArray fzn_test_long_rows(int size)
{
	return QByteArray("\x89PNG\r\n\x1a\n", 8)
	       + fzn_test_chunk("IHDR", fzn_test_be32(256) + fzn_test_be32(128) + QByteArray("\x08\x02\0\0\0", 5))
	       + fzn_test_chunk("IDAT", qCompress(QByteArray(size, '\0'), 9).mid(4)) + fzn_test_chunk("IEND", QByteArray());
}

/* `picture` in steps, its last scan over and over up to `size` bytes. */
static inline QByteArray fzn_test_scans(const QImage &picture, int size)
{
	QByteArray out = fzn_test_saved(picture, "JPG", true);
	const qsizetype at = out.lastIndexOf(QByteArray("\xff\xda", 2));
	const QByteArray last = out.mid(at, out.size() - 2 - at);

	out.chop(2);
	while (at > 0 && out.size() + last.size() + 2 <= size)
		out += last;
	return out + QByteArray("\xff\xd9", 2);
}

#endif
