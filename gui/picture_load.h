/*
 * A PICTURE READ FROM THE NODE AND DECODED, in short steps from the event loop
 * (`long_work.h`), sec 1767: the bytes of a file this host has whole, asked for
 * a few slices at a time, decoded to fit a box.
 *
 * SOMEBODY ELSE WROTE THESE BYTES, so what they are is read from their first
 * few and from nothing the sender says, and only four decoders are ever given
 * them: JPEG, PNG, WebP and GIF. Qt would otherwise try every plugin there is,
 * SVG and PDF among them.
 */
#ifndef FZN_GUI_PICTURE_LOAD_H
#define FZN_GUI_PICTURE_LOAD_H

#include "long_work.h"
#include "picture_plain.h"
#include "rpc_ask.h"
#include "staged_file.h"

#include <QBuffer>
#include <QCoreApplication>
#include <QFile>
#include <QByteArray>
#include <QImage>
#include <QImageReader>
#include <QSize>
#include <QString>

#include <cstring>
#include <functional>
#include <memory>
#include <utility>

/* The most bytes read for a picture, and its longest side. */
#define FZN_PICTURE_BYTES_MAX (24u * 1024u * 1024u)
#define FZN_PICTURE_SIDE_MAX 20000
/* PIXELS GONE OVER for a JPEG, its scans each over all: one of 50 million in
 * ten, or of 400 million in one. */
#define FZN_PICTURE_SCANNED_MAX 500000000ull
/* Slices asked for in a step, each FZN_RPC_LIBRARY_PLAY_MAX_SLICE. */
#define FZN_PICTURE_STEP 8

/* Whether a file so named is worth reading as a picture. */
static inline bool fzn_picture_named(const QString &name)
{
	for (const char *end : { ".jpg", ".jpeg", ".png", ".webp", ".gif" })
		if (name.endsWith(QLatin1String(end), Qt::CaseInsensitive))
			return true;
	return false;
}

/* WHAT A PICTURE CAME TO, sec 1999: drawn, or why not, or drawn with a fault. */
enum fzn_picture_said {
	FZN_PICTURE_WELL = 0,
	FZN_PICTURE_NONE,      /* none of the four by its first bytes */
	FZN_PICTURE_TOO_LARGE, /* more pixels than are drawn here */
	FZN_PICTURE_DAMAGED,   /* cut short or broken: drawn as far as it goes, or not */
};

struct fzn_picture_got {
	QImage image; /* null where nothing could be drawn */
	int said = FZN_PICTURE_NONE;
	bool moves = false; /* more than one frame: a GIF's or a WebP's */
	QByteArray bytes;   /* a moving one's, to play it */
};

/* WHETHER THE BYTES END AS THEIR FORMAT ENDS, sec 1999: Qt draws a JPEG cut
 * half way as its top half over grey, and a GIF cut short as its frames so
 * far, and says nothing of either. A JPEG's end comes after its last scan
 * (an EXIF thumbnail ends earlier, inside its header); a PNG's IEND after its
 * last IDAT; a GIF's trailer is its last byte, but for zeroes after it; a
 * WebP's RIFF says its own length. */
static inline bool fzn_picture_ends(const QByteArray &bytes, const char *format)
{
	if (!strcmp(format, "jpeg")) {
		const qsizetype scan = bytes.lastIndexOf(QByteArray("\xff\xda", 2));
		return scan > 0 && bytes.indexOf(QByteArray("\xff\xd9", 2), scan) > scan;
	}
	if (!strcmp(format, "png")) {
		const qsizetype end = bytes.lastIndexOf("IEND");
		return end > bytes.lastIndexOf("IDAT") && end + 8 <= bytes.size();
	}
	if (!strcmp(format, "gif")) {
		qsizetype last = bytes.size() - 1;
		while (last > 0 && bytes.at(last) == '\0')
			last--;
		return last > 12 && bytes.at(last) == ';';
	}
	if (bytes.size() < 12)
		return false;
	const uchar *b = (const uchar *)bytes.constData();
	const quint64 riff = (quint64)b[4] | (quint64)b[5] << 8 | (quint64)b[6] << 16 | (quint64)b[7] << 24;
	return riff + 8 <= (quint64)bytes.size();
}

/* `bytes` decoded to fit `box`, never enlarged, and what they came to.
 * TOO LARGE is said of one with more than FZN_PICTURE_SIDE_MAX a side, or more
 * pixels than Qt will hold at once, where its decoder cannot scale as it reads;
 * a JPEG's can, to an eighth, and is drawn smaller whatever its size until even
 * that is more than Qt holds. */
static inline fzn_picture_got fzn_picture_read(const QByteArray &bytes, const QSize &box)
{
	const char *format = fzn_picture_format(bytes);
	fzn_picture_got got;

	if (!format)
		return got;
	/* WHAT IS PACKED BESIDE THE PICTURE is not unpacked, sec 2182. */
	QByteArray plain = fzn_picture_plain(bytes);
	if (plain.isEmpty()) {
		got.said = FZN_PICTURE_TOO_LARGE;
		return got;
	}
	QBuffer buf(&plain);
	buf.open(QIODevice::ReadOnly);
	QImageReader reader(&buf, format);
	reader.setAutoDetectImageFormat(false);
	reader.setAutoTransform(true);
	const QSize size = reader.size();
	got.said = FZN_PICTURE_DAMAGED;
	if (!size.isValid() || size.isEmpty())
		return got;
	const bool scales = reader.supportsOption(QImageIOHandler::ScaledSize);
	const quint64 pixels = (quint64)size.width() * (quint64)size.height();
	const bool huge = size.width() > FZN_PICTURE_SIDE_MAX || size.height() > FZN_PICTURE_SIDE_MAX
	                  || pixels * 4u > (quint64)QImageReader::allocationLimit() * 1024u * 1024u;
	/* EACH SCAN OF A JPEG goes over all of it, however small it is drawn. */
	const bool slow = !strcmp(format, "jpeg")
	                  && pixels * (quint64)fzn_jpeg_scans(reinterpret_cast<const uint8_t *>(plain.constData()), (size_t)plain.size(),
	                                                      FZN_PICTURE_SCANS_MAX)
	                             > FZN_PICTURE_SCANNED_MAX;
	if ((huge && !scales) || slow) {
		got.said = FZN_PICTURE_TOO_LARGE;
		return got;
	}
	got.moves = reader.supportsAnimation() && reader.imageCount() > 1;
	/* TURNED AFTER IT IS SCALED, so a quarter turn's box lies on its side. */
	const bool on_side = reader.transformation() & QImageIOHandler::TransformationRotate90;
	const QSize within = on_side ? box.transposed() : box;
	if (size.width() > within.width() || size.height() > within.height())
		reader.setScaledSize(size.scaled(within, Qt::KeepAspectRatio).expandedTo(QSize(1, 1)));
	if (!reader.read(&got.image)) {
		got.image = QImage();
		got.moves = false;
		got.said = huge ? FZN_PICTURE_TOO_LARGE : FZN_PICTURE_DAMAGED;
		return got;
	}
	got.said = fzn_picture_ends(bytes, format) ? FZN_PICTURE_WELL : FZN_PICTURE_DAMAGED;
	if (got.moves)
		got.bytes = plain;
	return got;
}

/* `bytes` decoded to fit `box`, never enlarged; null where they will not. */
static inline QImage fzn_picture_decode(const QByteArray &bytes, const QSize &box) { return fzn_picture_read(bytes, box).image; }

/* WHAT A PICTURE THAT CAME TO `said` IS SAID AS, after its line; empty for one
 * drawn whole and still. */
static inline QString fzn_picture_words(int said, bool moves)
{
	switch (said) {
	case FZN_PICTURE_TOO_LARGE:
		return QCoreApplication::translate("fzn_picture", "Too large to show here.");
	case FZN_PICTURE_DAMAGED:
		return QCoreApplication::translate("fzn_picture", "The file is damaged: part of the picture is missing.");
	case FZN_PICTURE_WELL:
		return moves ? QCoreApplication::translate("fzn_picture", "It moves: show it to see it play.") : QString();
	}
	return QString();
}

/* WHETHER THE PICTURE AT `path`, here, is cut short or broken by its ends
 * (`fzn_picture_ends`): what its sender is told before it goes. A file that is
 * none of the four, cannot be read, or is past FZN_PICTURE_BYTES_MAX is not
 * looked at. */
static inline bool fzn_picture_file_damaged(const QString &path)
{
	QFile in(path);

	if (!fzn_open_picked(in, QIODevice::ReadOnly) || in.size() < 16 || in.size() > (qint64)FZN_PICTURE_BYTES_MAX)
		return false;
	const char *format = fzn_picture_format(in.peek(16));
	if (!format)
		return false;
	const uchar *b = in.map(0, in.size());
	const QByteArray all = b ? QByteArray::fromRawData((const char *)b, (qsizetype)in.size()) : in.readAll();
	const bool damaged = !fzn_picture_ends(all, format);
	if (b)
		in.unmap(const_cast<uchar *>(b));
	return damaged;
}

/* A WHOLE FILE'S BYTES, asked for a few slices at a step. */
class fzn_file_load {
public:
	/* READ the file `root`, at most `most` bytes, then `done` with them -- none
	 * for one not whole here, larger, or that `is` says by its first bytes is
	 * not what was wanted, of which no more is read. False while one is read. */
	bool start(fzn_gui_rpc *rpc, const QByteArray &root, uint64_t most, std::function<bool(const QByteArray &)> is,
	           std::function<void(const QByteArray &)> done)
	{
		if (m_work.running() || root.size() != 32)
			return false;
		auto slice = std::make_shared<fzn_rpc_library_play_resp_t>();
		auto bytes = std::make_shared<QByteArray>();
		return m_work.start([rpc, root, most, is, done, slice, bytes]() {
			for (int i = 0; i < FZN_PICTURE_STEP; i++) {
				if (fzn_rpc_library_play(&rpc->c, (const uint8_t *)root.constData(), (uint64_t)bytes->size(),
				                         FZN_RPC_LIBRARY_PLAY_MAX_SLICE, slice.get())
				            != FZN_RPC_OK
				    || slice->underrun || !slice->complete || !slice->data_len || slice->size > most) {
					done(QByteArray());
					return (int)FZN_WORK_DONE;
				}
				const bool first = bytes->isEmpty();
				bytes->append((const char *)slice->data, (int)slice->data_len);
				if (first && !is(*bytes)) {
					done(QByteArray());
					return (int)FZN_WORK_DONE;
				}
				if ((uint64_t)bytes->size() >= slice->size) {
					done(*bytes);
					return (int)FZN_WORK_DONE;
				}
			}
			return (int)FZN_WORK_MORE;
		});
	}
	void cancel() { m_work.cancel(); }
	bool running() const { return m_work.running(); }

private:
	fzn_long_work m_work;
};

class fzn_picture_load {
public:
	/* READ the file `root`, then `done` with the picture and what it came to:
	 * no image for a file that is none, is not whole here or past
	 * FZN_PICTURE_BYTES_MAX, said FZN_PICTURE_NONE. False while one is being
	 * read. */
	bool start(fzn_gui_rpc *rpc, const QByteArray &root, const QSize &box,
	           std::function<void(const fzn_picture_got &)> done)
	{
		return m_file.start(
		        rpc, root, FZN_PICTURE_BYTES_MAX,
		        [](const QByteArray &first) { return fzn_picture_format(first) != nullptr; },
		        [box, done](const QByteArray &bytes) {
			        done(bytes.isEmpty() ? fzn_picture_got() : fzn_picture_read(bytes, box));
		        });
	}
	void cancel() { m_file.cancel(); }
	bool running() const { return m_file.running(); }

private:
	fzn_file_load m_file;
};

#endif
