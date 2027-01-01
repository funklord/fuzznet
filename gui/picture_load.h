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
#include <QThreadPool>

#include <atomic>
#include <cstring>
#include <functional>
#include <memory>
#include <utility>

/* The most bytes read for a picture, and its longest side. */
#define FZN_PICTURE_BYTES_MAX (24u * 1024u * 1024u)
#define FZN_PICTURE_SIDE_MAX 65535
/* PIXELS GONE OVER for a JPEG, its scans each over all: one of 200 million in
 * twelve, some two and a half seconds of a thread of its own. */
#define FZN_PICTURE_SCANNED_MAX 2500000000ull
/* AND WHAT IS DONE AT ONCE, on the window's thread: a few milliseconds. */
#define FZN_PICTURE_AT_ONCE 4000000ull
#define FZN_PICTURE_AT_ONCE_BYTES (512u * 1024u)
/* THE MOST PIXELS OF ONE THAT PLAYS: each frame is drawn on the window's thread,
 * whole, however small it is shown. */
#define FZN_PICTURE_PLAYS_MAX 4000000ull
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
	FZN_PICTURE_LATER,     /* more work than was asked to be done at once */
	FZN_PICTURE_PHONES,    /* HEIC or AVIF, for which there is no decoder here */
};

struct fzn_picture_got {
	QImage image; /* null where nothing could be drawn */
	QSize size;   /* the whole picture's, upright, where its file says one */
	int said = FZN_PICTURE_NONE;
	bool moves = false; /* more than one frame: a GIF's or a WebP's */
	bool still = false; /* it moves, and is too large to play */
	QByteArray bytes;   /* a moving one's, to play it */
};

/* WHETHER THESE ARE A PHONE'S PICTURE of the two kinds that are no JPEG: HEIC and
 * AVIF, which both begin with a box naming what they are, whatever the file is
 * called. */
static inline bool fzn_picture_phones(const QByteArray &bytes)
{
	if (bytes.size() < 12 || bytes.mid(4, 4) != QByteArray("ftyp"))
		return false;
	const QByteArray brand = bytes.mid(8, 4);
	for (const char *of : { "heic", "heix", "hevc", "heim", "heis", "mif1", "msf1", "avif", "avis" })
		if (brand == of)
			return true;
	return false;
}

/* AND BY ITS NAME, before any of it is here. */
static inline bool fzn_picture_phones_named(const QString &name)
{
	for (const char *end : { ".heic", ".heif", ".avif" })
		if (name.endsWith(QLatin1String(end), Qt::CaseInsensitive))
			return true;
	return false;
}

/* THE FEW FORMATS MORE that are read of a picture this user chose, where Qt has a reader
 * of them: null for none of those. */
static inline const char *fzn_picture_own_format(const QByteArray &bytes)
{
	QByteArray head = QByteArray::fromRawData(bytes.constData(), bytes.size());
	QBuffer look(&head);

	look.open(QIODevice::ReadOnly);
	const QByteArray is = QImageReader::imageFormat(&look);
	for (const char *of : { "heic", "heif", "avif", "tiff", "tif", "bmp" })
		if (is == of)
			return of;
	return nullptr;
}

/* `bytes` decoded to fit `box`, never enlarged, and what they came to.
 * TOO LARGE is said of one with more than FZN_PICTURE_SIDE_MAX a side, or more
 * pixels than Qt will hold at once, where its decoder cannot scale as it reads;
 * a JPEG's can, to an eighth, and is drawn smaller whatever its size until even
 * that is more than Qt holds. LATER is said, and nothing done, of one that is
 * more work than `at_most`, 0 for any. `own`, of a picture this user chose or
 * keeps, lets a few formats more be read where Qt has them.
 *
 * DAMAGED is said of one that does not end as its format ends, sec 1999: Qt draws
 * a JPEG cut half way as its top half over grey, and says nothing of it. */
static inline fzn_picture_got fzn_picture_read(const QByteArray &bytes, const QSize &box, quint64 at_most = 0, bool own = false)
{
	const char *format = fzn_picture_format(bytes);
	fzn_picture_got got;
	fzn_picture_sifted sifted;
	QByteArray other;

	if (!format && own) {
		format = fzn_picture_own_format(bytes);
		other = format;
	}
	if (!format) {
		got.said = fzn_picture_phones(bytes) ? FZN_PICTURE_PHONES : FZN_PICTURE_NONE;
		return got;
	}
	if (at_most && (quint64)bytes.size() > FZN_PICTURE_AT_ONCE_BYTES) {
		got.said = FZN_PICTURE_LATER;
		return got;
	}
	/* WHAT IS PACKED BESIDE THE PICTURE is not unpacked, sec 2182. */
	if (other.isEmpty()) {
		sifted = fzn_picture_sift(bytes);
	} else {
		sifted.bytes = bytes;
		sifted.whole = true;
	}
	QByteArray &plain = sifted.bytes;
	if (plain.isEmpty()) {
		got.said = sifted.heavy ? FZN_PICTURE_TOO_LARGE : FZN_PICTURE_DAMAGED;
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
	got.size = reader.transformation() & QImageIOHandler::TransformationRotate90 ? size.transposed() : size;
	const quint64 pixels = (quint64)size.width() * (quint64)size.height();
	/* A PNG OF 16 BITS a colour is twice as large while it is read: said to be
	 * damaged past 32 million pixels (sec 2196). */
	const unsigned each = !strcmp(format, "png") && plain.at(24) == 16 ? 8u : 4u;
	const bool huge = size.width() > FZN_PICTURE_SIDE_MAX || size.height() > FZN_PICTURE_SIDE_MAX
	                  || pixels * each > (quint64)QImageReader::allocationLimit() * 1024u * 1024u;
	/* EACH SCAN OF A JPEG goes over all of it, however small it is drawn. */
	const quint64 work = pixels * (quint64)qMax(1, sifted.scans);
	if ((huge && !scales) || work > FZN_PICTURE_SCANNED_MAX) {
		got.said = FZN_PICTURE_TOO_LARGE;
		return got;
	}
	if (at_most && work > at_most) {
		got.said = FZN_PICTURE_LATER;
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
	got.said = sifted.whole ? FZN_PICTURE_WELL : FZN_PICTURE_DAMAGED;
	got.still = got.moves && pixels > FZN_PICTURE_PLAYS_MAX;
	if (got.moves && !got.still)
		got.bytes = plain;
	return got;
}

/* `bytes` decoded to fit `box`, never enlarged; null where they will not. */
static inline QImage fzn_picture_decode(const QByteArray &bytes, const QSize &box) { return fzn_picture_read(bytes, box).image; }

/* WHAT A PICTURE THAT CAME TO `said` IS SAID AS, after its line; empty for one
 * drawn whole and still. */
static inline QString fzn_picture_words(int said, bool moves, bool still = false)
{
	switch (said) {
	case FZN_PICTURE_TOO_LARGE:
		return QCoreApplication::translate("fzn_picture", "Too large to show here.");
	case FZN_PICTURE_DAMAGED:
		return QCoreApplication::translate("fzn_picture", "The file is damaged: part of the picture is missing.");
	case FZN_PICTURE_PHONES:
		return QCoreApplication::translate("fzn_picture", "A picture in HEIC or AVIF, which cannot be shown here: save it to open it in another program.");
	case FZN_PICTURE_WELL:
		if (still)
			return QCoreApplication::translate("fzn_picture", "It moves, and is too large to play here.");
		return moves ? QCoreApplication::translate("fzn_picture", "It moves: show it to see it play.") : QString();
	}
	return QString();
}

/* WHETHER THE PICTURE AT `path`, here, is cut short or broken by its ends
 * (`fzn_picture_sift`): what its sender is told before it goes. A file that is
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
	const fzn_picture_sifted sifted = fzn_picture_sift(all, FZN_SIFT_END);
	/* HEAVY IS NOT DAMAGED: it goes as it is, and the other end says so. */
	const bool damaged = !sifted.whole && !sifted.heavy;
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

/* ONE PIECE OF WORK AT A TIME ON A THREAD of the program's pool, which ends before the
 * program does, and what came of it given to `done` on this one. */
template <class T> class fzn_pool_job {
public:
	/* False while one is under way. */
	bool start(std::function<T()> work, std::function<void(T &)> done)
	{
		struct one {
			T got;
			std::atomic<bool> done{ false };
		};
		if (m_waiting.running())
			return false;
		auto w = std::make_shared<one>();
		QThreadPool::globalInstance()->start([w, work]() {
			w->got = work();
			w->done.store(true);
		});
		return m_waiting.start([this, w, done]() {
			if (w->done.load()) {
				/* OVER BEFORE IT IS TOLD, as who is told may begin the
				 * next here: what this step holds goes with it. */
				const auto held = w;
				const auto told = done;

				m_waiting.cancel();
				told(held->got);
			}
			return (int)FZN_WORK_WAIT;
		});
	}
	/* LET GO: it is done to its end, nobody told, and what it made goes with it. */
	void cancel() { m_waiting.cancel(); }
	bool running() const { return m_waiting.running(); }

private:
	fzn_long_work m_waiting;
};

/* A PICTURE READ AND DRAWN ONE AT A TIME: a small one at once, a large one beside the
 * window, which goes on answering for the second it takes (sec 2196). */
class fzn_picture_job {
public:
	/* `done` with what `bytes` came to, on this thread; before this returns, for a
	 * small one. False while one is being drawn. */
	bool start(const QByteArray &bytes, const QSize &box, bool own, std::function<void(const fzn_picture_got &)> done)
	{
		if (m_job.running())
			return false;
		const fzn_picture_got soon = fzn_picture_read(bytes, box, FZN_PICTURE_AT_ONCE, own);
		if (soon.said != FZN_PICTURE_LATER) {
			done(soon);
			return true;
		}
		return m_job.start([bytes, box, own]() { return fzn_picture_read(bytes, box, 0, own); },
		                   [done](fzn_picture_got &got) { done(got); });
	}
	/* LET GO: it is drawn to its end, and nobody told. */
	void cancel() { m_job.cancel(); }
	bool running() const { return m_job.running(); }

private:
	fzn_pool_job<fzn_picture_got> m_job;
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
		if (running())
			return false;
		auto phones = std::make_shared<bool>(false);
		return m_file.start(
		        rpc, root, FZN_PICTURE_BYTES_MAX,
		        [phones](const QByteArray &first) {
			        *phones = fzn_picture_phones(first);
			        return fzn_picture_format(first) != nullptr;
		        },
		        [this, box, done, phones](const QByteArray &bytes) {
			        if (!bytes.isEmpty()) {
				        (void)m_job.start(bytes, box, false, done);
				        return;
			        }
			        fzn_picture_got none;
			        none.said = *phones ? FZN_PICTURE_PHONES : FZN_PICTURE_NONE;
			        done(none);
		        });
	}
	void cancel()
	{
		m_file.cancel();
		m_job.cancel();
	}
	bool running() const { return m_file.running() || m_job.running(); }

private:
	fzn_file_load m_file;
	fzn_picture_job m_job;
};

/* THE PICTURE AT `path`, which this user chose, to fit `box`: null where it is
 * none that is read, past FZN_PICTURE_BYTES_MAX among them. At once, as whoever
 * chose it waits for nothing else. */
static inline QImage fzn_picture_chosen(const QString &path, const QSize &box)
{
	QFile in(path);

	if (!fzn_open_picked(in, QIODevice::ReadOnly) || in.size() > (qint64)FZN_PICTURE_BYTES_MAX)
		return QImage();
	return fzn_picture_read(in.readAll(), box, 0, true).image;
}

#endif
