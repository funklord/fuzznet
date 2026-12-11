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
#include "rpc_ask.h"

#include <QBuffer>
#include <QByteArray>
#include <QImage>
#include <QImageReader>
#include <QSize>
#include <QString>

#include <functional>
#include <memory>
#include <utility>

/* The most bytes read for a picture, and its longest side. */
#define FZN_PICTURE_BYTES_MAX (24u * 1024u * 1024u)
#define FZN_PICTURE_SIDE_MAX 20000
/* Slices asked for in a step, each FZN_RPC_LIBRARY_PLAY_MAX_SLICE. */
#define FZN_PICTURE_STEP 8

/* The decoder for these bytes, by their first few; null for none of the four. */
static inline const char *fzn_picture_format(const QByteArray &bytes)
{
	return bytes.startsWith("\xff\xd8\xff")                                  ? "jpeg"
	       : bytes.startsWith("\x89PNG\r\n\x1a\n")                           ? "png"
	       : bytes.startsWith("GIF87a") || bytes.startsWith("GIF89a")        ? "gif"
	       : bytes.startsWith("RIFF") && bytes.mid(8, 4) == QByteArray("WEBP") ? "webp"
	                                                                         : nullptr;
}

/* Whether a file so named is worth reading as a picture. */
static inline bool fzn_picture_named(const QString &name)
{
	for (const char *end : { ".jpg", ".jpeg", ".png", ".webp", ".gif" })
		if (name.endsWith(QLatin1String(end), Qt::CaseInsensitive))
			return true;
	return false;
}

/* `bytes` decoded to fit `box`, never enlarged; null where they will not. */
static inline QImage fzn_picture_decode(QByteArray bytes, const QSize &box)
{
	const char *format = fzn_picture_format(bytes);
	QImage out;

	if (!format)
		return out;
	QBuffer buf(&bytes);
	buf.open(QIODevice::ReadOnly);
	QImageReader reader(&buf, format);
	reader.setAutoDetectImageFormat(false);
	reader.setAutoTransform(true);
	const QSize size = reader.size();
	if (!size.isValid() || size.isEmpty() || size.width() > FZN_PICTURE_SIDE_MAX
	    || size.height() > FZN_PICTURE_SIDE_MAX)
		return out;
	/* TURNED AFTER IT IS SCALED, so a quarter turn's box lies on its side. */
	const bool on_side = reader.transformation() & QImageIOHandler::TransformationRotate90;
	const QSize within = on_side ? box.transposed() : box;
	if (size.width() > within.width() || size.height() > within.height())
		reader.setScaledSize(size.scaled(within, Qt::KeepAspectRatio).expandedTo(QSize(1, 1)));
	return reader.read(&out) ? out : QImage();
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
	/* READ the file `root`, then `done` with the picture, or a null one for a
	 * file that is none, is not whole here or is too large. False while one is
	 * being read. */
	bool start(fzn_gui_rpc *rpc, const QByteArray &root, const QSize &box, std::function<void(const QImage &)> done)
	{
		return m_file.start(
		        rpc, root, FZN_PICTURE_BYTES_MAX,
		        [](const QByteArray &first) { return fzn_picture_format(first) != nullptr; },
		        [box, done](const QByteArray &bytes) { done(fzn_picture_decode(bytes, box)); });
	}
	void cancel() { m_file.cancel(); }
	bool running() const { return m_file.running(); }

private:
	fzn_file_load m_file;
};

#endif
