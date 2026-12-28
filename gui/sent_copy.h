/*
 * WHAT IS SENT OF A PICTURE OR A VIDEO, sec 1773: a copy that does not say where
 * it was taken, and of a photograph one no larger than a screen has use for.
 *
 * WHERE is taken out of every one, by writing zeroes over what says it
 * (`fzn_media_place_spans`); the rest of the file is as it was. A photograph of
 * more than FZN_SENT_SIDE on its longer side, or a JPEG past FZN_SENT_BYTES, is
 * drawn again at that size -- upright, and with nothing the camera wrote --
 * unless `whole`. Anything else is sent as it is, and not copied.
 *
 * WHAT CANNOT BE DONE IS NOT SENT: a copy that would not be written, or a file
 * that says where in more places than were counted, is refused with why. Run by
 * `fzn_sent_copy_job` on a thread of its own: a photograph of fifty million
 * pixels takes a phone a second.
 */
#ifndef FZN_GUI_SENT_COPY_H
#define FZN_GUI_SENT_COPY_H

#include "picture_load.h"
#include "staged_file.h"

extern "C" {
#include "../media/tags.h"
}

#include <QCoreApplication>
#include <QFile>
#include <QImage>
#include <QImageReader>
#include <QImageWriter>
#include <QString>
#include <QTemporaryFile>
#include <QThread>

#include <atomic>
#include <memory>

/* The longer side of a photograph as it is sent, the most bytes of one that is
 * sent as it is, and the quality it is drawn again at: the C rule's (sec 1794),
 * so a terminal and this window send a photograph one way. */
#include "../term/sent_smaller.h"
#define FZN_SENT_SPANS 64u
/* LONGER THAN THIS it is sent as it is: a screenshot rolled down a long page would
 * be a thread at FZN_SENT_SIDE. */
#define FZN_SENT_WAS_MAX 20000

struct fzn_sent_copy {
	QString from;  /* the file, where this process reads it */
	bool whole = false;
	std::unique_ptr<QTemporaryFile> made; /* the copy, where one was made */
	bool smaller = false, placeless = false;
	QString why; /* said where it may not be sent */
};

static inline QString fzn_sent_tr(const char *text) { return QCoreApplication::translate("fzn_sent_copy", text); }

/* A PHOTOGRAPH DRAWN SMALLER into `c->made`: false to send the one there is. */
static inline bool fzn_sent_smaller(fzn_sent_copy *c, const QByteArray &head)
{
	const char *format = fzn_picture_format(head);
	const bool jpeg = format && !strcmp(format, "jpeg");

	if (!format || !strcmp(format, "gif"))
		return false;
	QImageReader reader(c->from, format);
	reader.setAutoDetectImageFormat(false);
	reader.setAutoTransform(true);
	const QSize size = reader.size();
	if (!size.isValid() || (reader.supportsAnimation() && reader.imageCount() > 1)
	    || size.width() > FZN_SENT_WAS_MAX || size.height() > FZN_SENT_WAS_MAX)
		return false;
	const bool large = qMax(size.width(), size.height()) > FZN_SENT_SIDE;
	if (!large && !(jpeg && QFile(c->from).size() > FZN_SENT_BYTES))
		return false;
	if (large)
		reader.setScaledSize(size.scaled(FZN_SENT_SIDE, FZN_SENT_SIDE, Qt::KeepAspectRatio));
	QImage img;
	if (!reader.read(&img))
		return false;
	/* NOTHING THE CAMERA WROTE, a PNG's text among it. */
	for (const QString &key : img.textKeys())
		img.setText(key, QString());
	auto out = std::make_unique<QTemporaryFile>(fzn_staged_template("send"));
	if (!out->open())
		return false;
	QImageWriter writer(out.get(), jpeg ? "jpeg" : format);
	if (jpeg)
		writer.setQuality(FZN_SENT_QUALITY);
	if (!writer.write(img) || !out->flush() || out->size() <= 0 || out->size() >= QFile(c->from).size())
		return false;
	c->made = std::move(out);
	c->smaller = true;
	return true;
}

static inline void fzn_sent_prepare(fzn_sent_copy *c)
{
	QFile in(c->from);

	/* NOT READ HERE, or empty: the node says what is wrong with it. */
	if (!in.open(QIODevice::ReadOnly) || in.size() < 12)
		return;
	if (!c->whole && fzn_sent_smaller(c, in.peek(16)))
		in.setFileName(c->made->fileName());
	if (c->made && (in.close(), !in.open(QIODevice::ReadOnly))) {
		c->why = fzn_sent_tr("The picture could not be made ready to send.");
		return;
	}
	const qint64 size = in.size();
	const uchar *b = in.map(0, size);
	fzn_media_span_t span[FZN_SENT_SPANS];
	if (!b) {
		c->why = fzn_sent_tr("The file could not be read for where it was taken.");
		return;
	}
	const size_t n = fzn_media_place_spans(b, (size_t)size, span, FZN_SENT_SPANS);
	in.unmap(const_cast<uchar *>(b));
	if (!n) {
		c->placeless = c->smaller;
		return;
	}
	auto out = std::make_unique<QTemporaryFile>(fzn_staged_template("send"));
	bool ok = n <= FZN_SENT_SPANS && out->open() && in.seek(0) && fzn_copy_whole(in, *out);
	for (size_t i = 0; ok && i < n; i++)
		ok = out->seek((qint64)span[i].at)
		     && out->write(QByteArray((int)span[i].len, '\0')) == (qint64)span[i].len;
	if (!ok || !out->flush()) {
		c->why = fzn_sent_tr("Where it was taken could not be taken out of it, so it was not sent.");
		return;
	}
	c->made = std::move(out);
	c->placeless = true;
}

/* THE SAME ON A THREAD, asked after by `done`. Gone, it waits for the thread. */
class fzn_sent_copy_job {
public:
	fzn_sent_copy_job(const QString &from, bool whole)
	{
		m_copy.from = from;
		m_copy.whole = whole;
		m_thread.reset(QThread::create([this]() {
			fzn_sent_prepare(&m_copy);
			m_done.store(true);
		}));
		m_thread->start();
	}
	~fzn_sent_copy_job() { m_thread->wait(); }
	bool done() const { return m_done.load(); }
	/* Only once it is done. */
	const fzn_sent_copy &copy() const { return m_copy; }

private:
	fzn_sent_copy m_copy;
	std::atomic<bool> m_done{ false };
	std::unique_ptr<QThread> m_thread;
};

#endif
