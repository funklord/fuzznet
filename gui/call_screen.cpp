/* A screen shown in a call, as pictures: call_screen.h, fuzznet sec 2182. */
#include "call_screen.h"
#include "picture_plain.h"

extern "C" {
#include "../media/screen.h"
}

#include <QBuffer>
#include <QHash>
#include <QImageReader>
#include <QList>
#include <QPainter>
#include <QRandomGenerator>

#include <string.h>

/* TILES MADE A TICK, at most: each is a few ms of the window's thread. */
#define TILES_A_TICK 4
/* THE END SAID this often, and this far apart: a word may be lost. */
#define OVER_SAID 3
#define OVER_APART_MS 300u

static QByteArray saved(const QImage &image, const char *format, int quality)
{
	QByteArray out;
	QBuffer buf(&out);

	buf.open(QIODevice::WriteOnly);
	return image.save(&buf, format, quality) ? out : QByteArray();
}

/* OF AT MOST 256 COLOURS, as most of a window is: those and an index each,
 * a third of the PNG; null where there are more. */
static QImage by_index(const QImage &tile)
{
	QHash<QRgb, uchar> known;
	QList<QRgb> colours;
	QImage out(tile.size(), QImage::Format_Indexed8);
	QRgb last = 0;
	uchar as = 0;

	for (int y = 0; y < tile.height(); y++) {
		const QRgb *from = reinterpret_cast<const QRgb *>(tile.constScanLine(y));
		uchar *to = out.scanLine(y);

		for (int x = 0; x < tile.width(); x++) {
			const QRgb c = from[x] | 0xff000000u;

			if (colours.isEmpty() || c != last) {
				const auto at = known.constFind(c);

				if (at != known.constEnd()) {
					as = *at;
				} else if (colours.size() == 256) {
					return QImage();
				} else {
					as = (uchar)colours.size();
					known.insert(c, as);
					colours << c;
				}
				last = c;
			}
			to[x] = as;
		}
	}
	out.setColorTable(colours);
	return out;
}

QByteArray fzn_screen_tile_encode(const QImage &tile, size_t max)
{
	if (tile.isNull())
		return QByteArray();
	/* ITS PIXELS, and nothing a capture says beside them: a colour profile
	 * and texts go into the file, which is refused at the other end for them. */
	const QImage from = tile.convertToFormat(QImage::Format_RGB32);
	const QImage whole(from.constBits(), from.width(), from.height(), from.bytesPerLine(), QImage::Format_RGB32);
	const QImage few = by_index(whole);
	QByteArray out = fzn_png_sift(saved(few.isNull() ? whole : few, "PNG", 50), FZN_SIFT_OURS).bytes;

	if (!out.isEmpty() && (size_t)out.size() <= max)
		return out;
	/* A PHOTOGRAPH, or a page of small letters: what fits, stepping down,
	 * and at half its size where no quality a person can read does. */
	for (int quality = 90; quality >= 40; quality -= 10)
		if (!(out = saved(whole, "JPG", quality)).isEmpty() && (size_t)out.size() <= max)
			return out;
	const QImage half = whole.scaled(qMax(1, whole.width() / 2), qMax(1, whole.height() / 2), Qt::IgnoreAspectRatio,
	                                 Qt::SmoothTransformation);
	for (int quality = 80; quality >= 10; quality -= 10)
		if (!(out = saved(half, "JPG", quality)).isEmpty() && (size_t)out.size() <= max)
			return out;
	return QByteArray();
}

/* FROM SOMEBODY ELSE'S HOST: the two formats a tile is made in and no other
 * of Qt's readers, with nothing in it but the picture, and its size looked at
 * before it is unpacked. */
QImage fzn_screen_tile_decode(const uint8_t *picture, size_t len)
{
	const bool png = len > 4u && !memcmp(picture, "\x89PNG", 4), jpg = len > 2u && !memcmp(picture, "\xff\xd8", 2);

	if ((!png && !jpg) || !fzn_picture_is_plain(picture, len))
		return QImage();
	QByteArray bytes = QByteArray::fromRawData(reinterpret_cast<const char *>(picture), (int)len);
	QBuffer buf(&bytes);

	buf.open(QIODevice::ReadOnly);
	QImageReader r(&buf, png ? "PNG" : "JPG");
	const QSize size = r.size();

	r.setAutoTransform(false);
	if (!size.isValid() || size.width() > (int)FZN_SCREEN_TILE_W || size.height() > (int)FZN_SCREEN_TILE_H)
		return QImage();
	return r.read();
}

fzn_call_screen::fzn_call_screen(send_t send, size_t max)
    : m_send(std::move(send)), m_max(max), m_out(new fzn_screen_out), m_in(new fzn_screen_in)
{
	fzn_screen_out_begin(m_out, (uint8_t)QRandomGenerator::global()->bounded(256));
	memset(m_in, 0, sizeof(*m_in));
}

fzn_call_screen::~fzn_call_screen()
{
	delete m_out;
	delete m_in;
}

void fzn_call_screen::begin()
{
	fzn_screen_out_begin(m_out, m_out->share);
	m_showing = true;
	m_seen = false;
	m_over_left = 0;
	m_now = QImage();
	m_next = QSize();
	m_tiles_sent = 0;
}

void fzn_call_screen::end()
{
	if (!m_showing)
		return;
	m_showing = false;
	/* THE PICTURE LET GO with the press, so that there is none to send. */
	m_now = QImage();
	m_over_left = m_out->tiles ? OVER_SAID : 0;
	m_over_ms = 0;
}

void fzn_call_screen::show(const QImage &picture)
{
	if (!m_showing || picture.isNull())
		return;
	QImage now = picture;

	if (now.width() > (int)FZN_SCREEN_SIDE_MAX || now.height() > (int)FZN_SCREEN_SIDE_MAX)
		now = now.scaled((int)FZN_SCREEN_SIDE_MAX, (int)FZN_SCREEN_SIDE_MAX, Qt::KeepAspectRatio,
		                 Qt::SmoothTransformation);
	now = now.convertToFormat(QImage::Format_RGB32);
	/* A SIZE THAT STANDS: a window drawn larger by its corner has another at
	 * each picture, and each would be sent whole. */
	if (!m_now.isNull() && now.size() != m_now.size() && now.size() != m_next) {
		m_next = now.size();
		return;
	}
	m_next = QSize();
	const int news = fzn_screen_out_size(m_out, (unsigned)now.width(), (unsigned)now.height());

	if (news == 0 && !m_now.isNull())
		for (size_t t = 0; t < m_out->tiles; t++) {
			unsigned x, y, w, h;

			fzn_screen_tile_at(m_out->width, m_out->height, t, &x, &y, &w, &h);
			for (unsigned row = y; row < y + h; row++)
				if (memcmp(now.constScanLine((int)row) + 4u * x, m_now.constScanLine((int)row) + 4u * x,
				           4u * w)) {
					fzn_screen_out_changed(m_out, t);
					break;
				}
		}
	m_now = now;
}

bool fzn_call_screen::tick(uint64_t now_ms)
{
	uint8_t word[FZN_SCREEN_WORD_MAX];
	size_t n;

	if (!m_showing) {
		if (m_over_left > 0 && (!m_over_ms || now_ms - m_over_ms >= OVER_APART_MS)) {
			fzn_screen_word_t w;

			memset(&w, 0, sizeof(w));
			w.kind = FZN_SCREEN_OVER;
			w.share = m_out->share;
			if ((n = fzn_screen_write(&w, word, sizeof(word))) != 0u)
				(void)m_send(word, n, (uint32_t)now_ms);
			m_over_ms = now_ms;
			m_over_left--;
		}
		return m_over_left > 0;
	}
	if (m_now.isNull())
		return true;
	if ((n = fzn_screen_out_state(m_out, now_ms, word, sizeof(word))) != 0u)
		(void)m_send(word, n, (uint32_t)now_ms);
	for (int i = 0, t; i < TILES_A_TICK && (t = fzn_screen_out_next(m_out, now_ms)) >= 0; i++) {
		QByteArray frame((qsizetype)m_max, Qt::Uninitialized);
		fzn_screen_word_t w;
		unsigned x, y, wide, high;

		fzn_screen_tile_at(m_out->width, m_out->height, (size_t)t, &x, &y, &wide, &high);
		const QByteArray picture = fzn_screen_tile_encode(m_now.copy((int)x, (int)y, (int)wide, (int)high),
		                                                  m_max - FZN_SCREEN_TILE_HEAD);
		memset(&w, 0, sizeof(w));
		w.kind = FZN_SCREEN_TILE;
		w.share = m_out->share;
		w.width = m_out->width;
		w.height = m_out->height;
		w.number = (uint16_t)t;
		w.version = fzn_screen_out_version(m_out, (size_t)t);
		w.picture = reinterpret_cast<const uint8_t *>(picture.constData());
		w.picture_len = (size_t)picture.size();
		n = fzn_screen_write(&w, reinterpret_cast<uint8_t *>(frame.data()), m_max);
		/* NOT GOT AWAY, or not made: counted as sent, and asked for again
		 * by whoever then has it not. */
		if (n && m_send(reinterpret_cast<const uint8_t *>(frame.constData()), n, (uint32_t)now_ms))
			m_tiles_sent++;
		fzn_screen_out_sent(m_out, (size_t)t, n, now_ms);
	}
	return true;
}

void fzn_call_screen::spent(size_t bytes) { fzn_screen_out_spent(m_out, bytes); }

void fzn_call_screen::drop()
{
	const bool had = !m_view.isNull();

	m_view = QImage();
	if (had && m_told)
		m_told();
}

void fzn_call_screen::forget()
{
	memset(m_in, 0, sizeof(*m_in));
	drop();
}

void fzn_call_screen::heard(uint16_t from, const uint8_t *media, size_t len, uint32_t at_ms, uint64_t now_ms)
{
	fzn_screen_word_t w;

	if (!fzn_screen_read(media, len, &w))
		return;
	if (w.kind == FZN_SCREEN_SEEN) {
		if (m_showing && fzn_screen_out_heard(m_out, &w, now_ms))
			m_seen = true;
		return;
	}
	if (from != m_from) {
		/* ONE AT A TIME, the first until it ends. */
		if (fzn_screen_in_live(m_in, now_ms) || w.kind == FZN_SCREEN_OVER)
			return;
		m_from = from;
		fzn_screen_in_another(m_in);
	}
	const int took = fzn_screen_in_take(m_in, &w, at_ms, now_ms);

	if (took & FZN_SCREEN_TOOK_OVER)
		drop();
	if (took & FZN_SCREEN_TOOK_NEW) {
		m_view = QImage(w.width, w.height, QImage::Format_RGB32);
		if (m_view.isNull()) {
			forget();
			return;
		}
		m_view.fill(QColor(48, 48, 48));
	}
	if (!(took & FZN_SCREEN_TOOK_WORD))
		return;
	if (w.kind == FZN_SCREEN_TILE && fzn_screen_in_news(m_in, &w)) {
		unsigned x, y, wide, high;

		/* NO MORE A SECOND THAN A SENDER MAKES: the rest is asked for
		 * again, as what was lost is. */
		if (!fzn_screen_in_may(m_in, now_ms))
			return;
		const QImage tile = fzn_screen_tile_decode(w.picture, w.picture_len);

		if (tile.isNull()) {
			m_refused++;
			return;
		}
		fzn_screen_tile_at(w.width, w.height, w.number, &x, &y, &wide, &high);
		QPainter p(&m_view);

		p.setRenderHint(QPainter::SmoothPixmapTransform);
		p.drawImage(QRect((int)x, (int)y, (int)wide, (int)high), tile);
		p.end();
		fzn_screen_in_drew(m_in, &w);
		if (m_told)
			m_told();
	} else if ((took & FZN_SCREEN_TOOK_NEW) && m_told) {
		m_told();
	}
	if (w.kind == FZN_SCREEN_STATE) {
		uint8_t word[FZN_SCREEN_WORD_MAX];
		const size_t n = fzn_screen_in_seen(m_in, &w, word, sizeof(word));

		if (n)
			(void)m_send(word, n, (uint32_t)now_ms);
	}
}

bool fzn_call_screen::overview(uint16_t from, const QImage &small, uint64_t now_ms)
{
	if (from != m_from || !fzn_screen_in_live(m_in, now_ms))
		return false;
	/* WHERE TILES HAVE NOT COME, it stands in for them. */
	if (!whole() && !m_view.isNull()) {
		QPainter p(&m_view);
		const double sx = (double)small.width() / m_view.width(), sy = (double)small.height() / m_view.height();

		p.setRenderHint(QPainter::SmoothPixmapTransform);
		for (size_t t = 0; t < m_in->tiles; t++) {
			unsigned x, y, w, h;

			if (m_in->held[t])
				continue;
			fzn_screen_tile_at(m_in->width, m_in->height, t, &x, &y, &w, &h);
			p.drawImage(QRectF(x, y, w, h), small, QRectF(x * sx, y * sy, w * sx, h * sy));
		}
		p.end();
		if (m_told)
			m_told();
	}
	return true;
}

QImage fzn_call_screen::picture(uint64_t now_ms) const
{
	return fzn_screen_in_live(m_in, now_ms) ? m_view : QImage();
}

bool fzn_call_screen::whole() const
{
	for (size_t t = 0; t < m_in->tiles; t++)
		if (!m_in->held[t])
			return false;
	return m_in->tiles > 0u;
}
