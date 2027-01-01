/*
 * gui/picture_edit.h -- A PICTURE CHANGED BEFORE IT IS SENT, sec 2302: cut to the part that is
 * meant, turned, and parts of it covered, in the lines' place.
 *
 * WHAT IS SENT IS A NEW FILE OF THE PIXELS LEFT, and of nothing else: a photograph carries a
 * small copy of itself, which would show what was cut off, where it was taken, and its turn.
 * So nothing of the old file is copied; `fzn_picture_make` writes the pixels anew, from an
 * image that has never held more than them. The person's own file is only ever read.
 *
 * COVERED IS SOLID BLACK. What is blurred or made of squares can be worked back, as each
 * digit blurs to its own smear and there are only ten to try; of black there is nothing to
 * work from. It is drawn into the pixels before they are written, and is no layer.
 *
 * THE STEPS ARE KEPT AND NOT THEIR PIXELS, in the picture's own upright pixels: the page
 * shows a smaller one, and the whole is made once, beside the window, at Done.
 *
 * Header-only, with no Q_OBJECT.
 */
#ifndef FZN_GUI_PICTURE_EDIT_H
#define FZN_GUI_PICTURE_EDIT_H

#include "compact.h"
#include "picture_load.h"
#include "plain_label.h"
#include "staged_file.h"

#include <QColorSpace>
#include <QFile>
#include <QFileInfo>
#include <QImageWriter>
#include <QKeyEvent>
#include <QLabel>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QPixmap>
#include <QPushButton>
#include <QTemporaryDir>
#include <QTransform>
#include <QVBoxLayout>
#include <QVector>
#include <QWidget>
#include <QtEndian>

#include <qtkit/qtkit_announce.h>
#include <qtkit/qtkit_flow_layout.h>

#include <cmath>
#include <functional>
#include <memory>
#include <tuple>
#include <utility>

/* THE MOST BYTES of one that is changed: a photograph of 50 million pixels is some 30 MB. */
#define FZN_PICTURE_EDIT_BYTES_MAX (64u * 1024u * 1024u)
/* THE ONE SHOWN, its longer side; and where that leaves a long screenshot no width to see,
 * as many pixels however they lie. */
#define FZN_PICTURE_EDIT_SHOWN_PX 2048
#define FZN_PICTURE_EDIT_SHOWN_LEAST 600
/* THE SMALLEST PART that may be left or covered, each way: a slip leaves no speck. */
#define FZN_PICTURE_EDIT_LEAST 16
/* WELL ABOVE WHAT SENDING DRAWS A LARGE ONE AGAIN AT (term/sent_smaller.h), so that the two
 * after each other are not seen. */
#define FZN_PICTURE_EDIT_QUALITY 90

/* WHAT IS DONE TO A PICTURE, in the pixels of the whole of it, upright: which part is left,
 * what is covered, and how many quarters it is turned then, clockwise. */
struct fzn_picture_steps {
	QSize size;  /* the picture these are of */
	QRect frame;
	QVector<QRect> covers;
	int turns = 0;

	bool operator==(const fzn_picture_steps &o) const
	{
		return size == o.size && frame == o.frame && covers == o.covers && turns == o.turns;
	}
	/* AS IT WAS, with nothing done to it. */
	bool none() const { return !turns && covers.isEmpty() && frame == QRect(QPoint(0, 0), size); }
	static fzn_picture_steps of(const QSize &size)
	{
		fzn_picture_steps s;

		s.size = size;
		s.frame = QRect(QPoint(0, 0), size);
		return s;
	}
};

/* WHERE `r` OF A PICTURE OF `of` PIXELS IS once that is turned clockwise, `turns` quarters. */
static inline QRect fzn_rect_turned(QRect r, QSize of, int turns)
{
	for (; turns > 0; turns--) {
		r = QRect(of.height() - r.y() - r.height(), r.x(), r.height(), r.width());
		of.transpose();
	}
	return r;
}

static inline QSize fzn_size_turned(const QSize &of, int turns) { return turns % 2 ? of.transposed() : of; }

/* WHERE `r` OF THE UPRIGHT PICTURE IS IN ITS FILE, which a camera leaves as it was held, `way`
 * what stands it upright: mirrored, then turned a quarter, as Qt does it. */
static inline QRect fzn_rect_stored(QRect r, const QSize &stored, QImageIOHandler::Transformations way)
{
	if (way & QImageIOHandler::TransformationRotate90)
		r = fzn_rect_turned(r, stored.transposed(), 3);
	if (way & QImageIOHandler::TransformationMirror)
		r.moveLeft(stored.width() - r.x() - r.width());
	if (way & QImageIOHandler::TransformationFlip)
		r.moveTop(stored.height() - r.y() - r.height());
	return r;
}

/* A PICTURE OPENED, to be changed or only to be shown small: its bytes, kept so that the steps
 * are done to what the person saw though the file is written over meanwhile. */
struct fzn_picture_opened {
	QByteArray bytes;
	fzn_picture_got got;
	bool may = false; /* it can be changed: whole, still, and not too large */
};

/* `in`, open, drawn to fit `side` each way. On any thread. */
static inline fzn_picture_opened fzn_picture_open(QFile &in, int side)
{
	fzn_picture_opened o;
	const QByteArray first = in.peek(64);

	/* A FILM OF GIGABYTES is not read to learn that it is none. */
	if (!fzn_picture_format(first) && !fzn_picture_phones(first) && !first.startsWith("BM") && !first.startsWith(QByteArray("II*\0", 4))
	    && !first.startsWith(QByteArray("MM\0*", 4)))
		return o;
	if (in.size() > (qint64)FZN_PICTURE_EDIT_BYTES_MAX) {
		o.got.said = FZN_PICTURE_TOO_LARGE;
		return o;
	}
	o.bytes = in.readAll();
	o.got = fzn_picture_read(o.bytes, QSize(side, side), 0, true);
	const QSize was = o.got.size, is = o.got.image.size();
	if (side >= FZN_PICTURE_EDIT_SHOWN_PX && is != was && qMin(is.width(), is.height()) < FZN_PICTURE_EDIT_SHOWN_LEAST) {
		const double by = qMin(1.0, std::sqrt((double)side * side / ((double)was.width() * was.height())));

		o.got = fzn_picture_read(o.bytes, QSize(qMax(1, int(was.width() * by)), qMax(1, int(was.height() * by))), 0, true);
	}
	/* A JPEG CAN BE SHOWN SMALL however large it is, and not be made. */
	const quint64 held = (quint64)was.width() * (quint64)was.height() * 4u, most = (quint64)QImageReader::allocationLimit() * 1024u * 1024u;
	if (most && held > most)
		o.got.said = FZN_PICTURE_TOO_LARGE;
	o.may = o.got.said == FZN_PICTURE_WELL && !o.got.moves && !o.got.image.isNull();
	return o;
}

/* THE COLOURS A PNG SAYS ITS NUMBERS ARE, which its reader here is not given (sec 2182): a phone's
 * or a Mac's screenshot says wide ones. None for another picture, or for more than a profile is. */
static inline QColorSpace fzn_png_colours(const QByteArray &bytes)
{
	const uint8_t *p = reinterpret_cast<const uint8_t *>(bytes.constData());
	const size_t len = (size_t)bytes.size();
	const quint32 most = 4u * 1024u * 1024u;

	for (size_t at = 8, n; fzn_picture_is_png(p, len) && at < len && (n = fzn_png_chunk(p, len, at)) && memcmp(p + at + 4, "IDAT", 4); at += n) {
		if (memcmp(p + at + 4, "iCCP", 4))
			continue;
		/* ITS NAME, a byte of how it is packed, and the profile. */
		const QByteArray part = bytes.mid((qsizetype)at + 8, (qsizetype)n - 12);
		const qsizetype name = part.indexOf('\0');

		if (name < 0 || name + 2 >= part.size() || !fzn_deflate_within((const uint8_t *)part.constData() + name + 2, (size_t)(part.size() - name - 2), most))
			break;
		QByteArray packed(4, '\0');
		qToBigEndian(most, packed.data());
		return QColorSpace::fromIccProfile(qUncompress(packed + part.mid(name + 2)));
	}
	return QColorSpace();
}

/* `bytes` WITH THE STEPS DONE: null where that could not be. Only the part that is left is read,
 * where the reader can, and it is changed where it lies: one of 50 million pixels is 200 MB, and
 * is there twice only while it is turned. */
static inline QImage fzn_picture_apply(const QByteArray &bytes, const fzn_picture_steps &s)
{
	const char *format = fzn_picture_format(bytes);
	QByteArray plain = format ? fzn_picture_plain(bytes) : bytes;
	QBuffer buf(&plain);
	QImage img;

	if (!format)
		format = fzn_picture_own_format(bytes);
	if (!format || !s.frame.isValid() || !buf.open(QIODevice::ReadOnly))
		return QImage();
	QImageReader reader(&buf, format);
	reader.setAutoDetectImageFormat(false);
	reader.setAutoTransform(true);
	const QSize stored = reader.size();
	const QImageIOHandler::Transformations way = reader.transformation();
	if ((way & QImageIOHandler::TransformationRotate90 ? stored.transposed() : stored) != s.size)
		return QImage();
	if (s.frame.size() != s.size)
		reader.setClipRect(fzn_rect_stored(s.frame, stored, way));
	/* ANOTHER SIZE THAN ASKED FOR is another part of it, and is not sent. */
	if (!reader.read(&img) || img.size() != s.frame.size())
		return QImage();
	/* THE COLOURS AS EVERY SCREEN READS THEM, as what said otherwise is left behind. */
	if (const QColorSpace said = fzn_png_colours(bytes); said.isValid())
		img.setColorSpace(said);
	if (img.colorSpace().isValid())
		img.convertToColorSpace(QColorSpace(QColorSpace::SRgb));
	/* AND NO COLOUR UNDER WHAT IS CLEAR: a picture keeps those where nobody sees them. */
	img.convertTo(img.hasAlphaChannel() ? QImage::Format_ARGB32_Premultiplied : QImage::Format_RGB32);
	if (img.isNull())
		return img;
	{
		QPainter p(&img);

		p.setCompositionMode(QPainter::CompositionMode_Source);
		for (const QRect &c : s.covers)
			p.fillRect(c.translated(-s.frame.topLeft()), QColor(0, 0, 0));
	}
	return s.turns % 4 ? img.transformed(QTransform().rotate(90 * (s.turns % 4))) : img;
}

/* A NEW PICTURE, in a directory of its own that goes with it; no path where none was made. */
struct fzn_picture_made {
	std::unique_ptr<QTemporaryDir> dir;
	QString path;
};

/* `img` AS A FILE OF ITS PIXELS ALONE, called as `name` was: a photograph as a JPEG, and a
 * screenshot, whose letters a JPEG smears, as a PNG. */
static inline fzn_picture_made fzn_picture_write(const QImage &img, const QByteArray &was, const QString &name)
{
	const char *format = fzn_picture_format(was);
	const bool photo = format ? !strcmp(format, "jpeg") || !strcmp(format, "webp") : fzn_picture_phones(was);
	const bool jpeg = photo && !img.hasAlphaChannel();
	const QString end = QFileInfo(name).suffix().toLower(), stem = QFileInfo(name).completeBaseName();
	const bool named = jpeg ? end == QLatin1String("jpg") || end == QLatin1String("jpeg") : end == QLatin1String("png");
	fzn_picture_made made;

	if (img.isNull())
		return made;
	made.dir = std::make_unique<QTemporaryDir>();
	if (!made.dir->isValid())
		return made;
	const QString path = made.dir->filePath(fzn_attachment_name(
	        (stem.isEmpty() ? QStringLiteral("picture") : stem) + QLatin1Char('.') + (named ? QFileInfo(name).suffix() : jpeg ? QStringLiteral("jpg") : QStringLiteral("png"))));
	QFile out(path);
	if (!out.open(QIODevice::WriteOnly | QIODevice::NewOnly, QFileDevice::ReadOwner | QFileDevice::WriteOwner))
		return made;
	/* THE PIXELS AND NO MORE: the image read holds the words of its file as well, which a
	 * writer puts in the new one. */
	const QImage bare(img.constBits(), img.width(), img.height(), img.bytesPerLine(), img.format());
	QImageWriter writer(&out, jpeg ? "jpeg" : "png");
	if (jpeg)
		writer.setQuality(FZN_PICTURE_EDIT_QUALITY);
	if (writer.write(bare) && out.flush() && out.error() == QFileDevice::NoError && out.size() > 0)
		made.path = path;
	return made;
}

static inline fzn_picture_made fzn_picture_make(const QByteArray &bytes, const fzn_picture_steps &s, const QString &name)
{
	return fzn_picture_write(fzn_picture_apply(bytes, s), bytes, name);
}

/* THE PICTURE BEING CHANGED, and the hand on it. TO CUT it shows the whole, with a frame round
 * what is left; TO COVER it shows what is left, as it will be sent, and larger for that.
 *
 * Every place in here is in the pixels of the whole picture as it lies TURNED, so that left is
 * left; the steps keep them upright (`kept`, `lying`). */
class fzn_picture_canvas : public QWidget {
public:
	explicit fzn_picture_canvas(QWidget *parent = nullptr) : QWidget(parent)
	{
		setFocusPolicy(Qt::StrongFocus);
		setMouseTracking(true);
		setMinimumSize(120, 96);
		setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
		setAccessibleName(QWidget::tr("The picture to be sent"));
	}
	/* AFTER EACH STEP, and where what is shown is another. */
	void on_changed(std::function<void()> changed) { m_changed = std::move(changed); }

	/* `all` THE STEPS, the last of them how it is now: those before are to be undone. */
	void set(const QImage &shown, const QVector<fzn_picture_steps> &all)
	{
		m_shown = shown;
		m_undo = all;
		m_now = m_undo.isEmpty() ? fzn_picture_steps() : m_undo.takeLast();
		m_grab = 0;
		m_run = 0;
		m_covering = false;
		m_drawn = QPixmap();
		changed();
	}
	void clear() { set(QImage(), {}); }
	const fzn_picture_steps &steps() const { return m_now; }
	QVector<fzn_picture_steps> all() const { return m_undo + QVector<fzn_picture_steps>{ m_now }; }
	bool covering() const { return m_covering; }
	void cover(bool on)
	{
		m_covering = on;
		m_run = 0;
		m_grab = 0;
		changed();
	}
	bool can_undo() const { return !m_undo.isEmpty(); }
	void undo()
	{
		if (m_undo.isEmpty())
			return;
		m_now = m_undo.takeLast();
		m_run = 0;
		m_grab = 0;
		changed();
	}
	void turn()
	{
		fzn_picture_steps to = m_now;

		to.turns = (to.turns + 1) % 4;
		step(to);
	}
	/* ONE COVERED IN THE MIDDLE of what is seen, to be moved by the arrows. */
	void add_cover()
	{
		const QRect in = view();
		QRect c(0, 0, qMax(in.width() / 4, qMin(in.width(), FZN_PICTURE_EDIT_LEAST)), qMax(in.height() / 4, qMin(in.height(), FZN_PICTURE_EDIT_LEAST)));

		c.moveTopLeft(in.topLeft() + QPoint((in.width() - c.width()) / 2, (in.height() - c.height()) / 2));
		put_cover(c);
	}
	/* THE PART that the arrows move: the frame, or the cover last put, if any. */
	QRect held() const { return lying(!m_covering ? m_now.frame : m_now.covers.isEmpty() ? QRect() : m_now.covers.last()); }
	/* THE PART SHOWN, and where in this widget one of its places is. For a test, too. */
	QRect view() const { return m_covering ? lying(m_now.frame) : QRect(QPoint(0, 0), whole()); }
	QRectF on_screen(const QRect &r) const
	{
		const double s = scale();
		const QRect v = view();
		const QPointF from((width() - v.width() * s) / 2, (height() - v.height() * s) / 2);

		return QRectF(from.x() + (r.x() - v.x()) * s, from.y() + (r.y() - v.y()) * s, r.width() * s, r.height() * s);
	}
	QSize sizeHint() const override { return QSize(360, 300); }

protected:
	void paintEvent(QPaintEvent *) override
	{
		if (m_shown.isNull())
			return;
		QPainter p(this);
		const QRect v = view();
		const QRectF at = on_screen(v);
		const QColor mark = hasFocus() ? palette().color(QPalette::Highlight) : QColor(Qt::white);

		draw_picture(at.size(), v);
		p.drawPixmap(at, m_drawn, QRectF(m_drawn.rect()));
		p.setClipRect(at);
		for (const QRect &c : m_now.covers)
			p.fillRect(on_screen(lying(c)), Qt::black);
		if (m_covering) {
			if (m_grab && !m_new.isEmpty())
				p.fillRect(on_screen(m_new), Qt::black);
			/* THE ONE THE ARROWS MOVE, which on a dark picture is not to be seen. */
			if (const QRect last = m_grab ? m_new : held(); !last.isEmpty())
				outline(p, on_screen(last), mark);
			return;
		}
		const QRectF f = on_screen(lying(m_now.frame));
		QPainterPath off;
		off.addRect(at);
		off.addRect(f);
		p.fillPath(off, QColor(0, 0, 0, 150));
		p.setClipping(false);
		outline(p, f, mark);
		/* THE CORNERS, for a hand to see where to take it. */
		const double l = qMin(18.0, qMin(f.width(), f.height()) / 2);
		for (const auto &[c, sx, sy] : { std::make_tuple(f.topLeft(), 1, 1), std::make_tuple(f.topRight(), -1, 1),
		                                 std::make_tuple(f.bottomLeft(), 1, -1), std::make_tuple(f.bottomRight(), -1, -1) }) {
			const QPolygonF corner({ c + QPointF(0, sy * l), c, c + QPointF(sx * l, 0) });

			p.setPen(QPen(Qt::black, 7, Qt::SolidLine, Qt::SquareCap, Qt::MiterJoin));
			p.drawPolyline(corner);
			p.setPen(QPen(mark, 4, Qt::SolidLine, Qt::SquareCap, Qt::MiterJoin));
			p.drawPolyline(corner);
		}
	}
	void mousePressEvent(QMouseEvent *event) override
	{
		if (event->button() != Qt::LeftButton || m_shown.isNull())
			return;
		setFocus(Qt::MouseFocusReason);
		m_run = 0;
		m_from = event->position();
		m_before = m_now;
		m_new = QRect();
		m_grab = m_covering ? MOVE : grabbed(m_from);
	}
	void mouseMoveEvent(QMouseEvent *event) override
	{
		if (!m_grab) {
			const int over = m_covering || m_shown.isNull() ? 0 : grabbed(event->position());

			setCursor(m_covering                                              ? Qt::CrossCursor
			          : over == (LEFT | TOP) || over == (RIGHT | BOTTOM)      ? Qt::SizeFDiagCursor
			          : over == (RIGHT | TOP) || over == (LEFT | BOTTOM)      ? Qt::SizeBDiagCursor
			          : over & (LEFT | RIGHT)                                 ? Qt::SizeHorCursor
			          : over & (TOP | BOTTOM)                                 ? Qt::SizeVerCursor
			          : over                                                  ? Qt::SizeAllCursor
			                                                                  : Qt::ArrowCursor);
			return;
		}
		if (m_covering) {
			/* EVERY PIXEL THE HAND WENT INTO, and none less. */
			const QPointF a = picture_at(m_from), b = picture_at(event->position());
			const QPoint lo((int)std::floor(qMin(a.x(), b.x())), (int)std::floor(qMin(a.y(), b.y())));
			const QPoint hi((int)std::ceil(qMax(a.x(), b.x())), (int)std::ceil(qMax(a.y(), b.y())));

			m_new = QRect(lo, QSize(hi.x() - lo.x(), hi.y() - lo.y())).intersected(view());
		} else {
			const QPointF by = (event->position() - m_from) / scale();

			m_now.frame = kept(moved(lying(m_before.frame), m_grab, by.toPoint()));
		}
		changed();
	}
	void mouseReleaseEvent(QMouseEvent *event) override
	{
		if (event->button() != Qt::LeftButton || !m_grab)
			return;
		const bool slip = (event->position() - m_from).manhattanLength() < SLIP_PX;
		const QRect c = m_new;

		m_grab = 0;
		m_new = QRect();
		if (m_covering) {
			/* A TAP COVERS NOTHING, as a speck nobody sees would be a step to undo. */
			if (!slip && !c.isEmpty())
				put_cover(c);
			else
				changed();
			return;
		}
		const fzn_picture_steps to = m_now;
		m_now = m_before;
		step(to);
	}
	void keyPressEvent(QKeyEvent *event) override
	{
		const int key = event->key();
		const int dx = key == Qt::Key_Left ? -1 : key == Qt::Key_Right ? 1 : 0, dy = key == Qt::Key_Up ? -1 : key == Qt::Key_Down ? 1 : 0;

		if (m_shown.isNull() || m_grab) {
			QWidget::keyPressEvent(event);
		} else if (event->matches(QKeySequence::Undo)) {
			undo();
		} else if (m_covering && (key == Qt::Key_Space || key == Qt::Key_Insert)) {
			add_cover();
		} else if (dx || dy) {
			nudge(dx, dy, event->modifiers() & Qt::ShiftModifier, event->modifiers() & Qt::ControlModifier);
		} else {
			QWidget::keyPressEvent(event);
		}
	}
	void focusInEvent(QFocusEvent *event) override
	{
		QWidget::focusInEvent(event);
		update();
	}
	void focusOutEvent(QFocusEvent *event) override
	{
		QWidget::focusOutEvent(event);
		update();
	}

private:
	enum { LEFT = 1, RIGHT = 2, TOP = 4, BOTTOM = 8, MOVE = 16 };
	/* HOW NEAR A CORNER a finger has to be, how far it goes before it is no tap, and how far
	 * an arrow goes, on the screen. */
	static constexpr int REACH_PX = 24, SLIP_PX = 5, ARROW_PX = 8, EDGE_PX = 8;

	QSize whole() const { return fzn_size_turned(m_now.size, m_now.turns); }
	QRect lying(const QRect &r) const { return r.isNull() ? r : fzn_rect_turned(r, m_now.size, m_now.turns); }
	QRect kept(const QRect &r) const { return fzn_rect_turned(r, whole(), (4 - m_now.turns) % 4); }
	double scale() const
	{
		const QSize v = view().size();

		if (v.isEmpty())
			return 1;
		return qBound(0.0001, qMin((width() - 2.0 * EDGE_PX) / v.width(), (height() - 2.0 * EDGE_PX) / v.height()), 8.0);
	}
	QPointF picture_at(const QPointF &p) const
	{
		const QRectF at = on_screen(view());

		return QPointF(view().topLeft()) + (p - at.topLeft()) / scale();
	}
	static void outline(QPainter &p, const QRectF &r, const QColor &mark)
	{
		p.setBrush(Qt::NoBrush);
		p.setPen(QPen(Qt::white, 4));
		p.drawRect(r);
		p.setPen(QPen(mark == QColor(Qt::white) ? QColor(Qt::black) : mark, 2));
		p.drawRect(r);
	}
	/* THE PART SHOWN, drawn once for as long as it is the same. */
	void draw_picture(const QSizeF &size, const QRect &part)
	{
		const double dpr = devicePixelRatioF();
		const QSize px = (size * dpr).toSize().expandedTo(QSize(1, 1));

		if (!m_drawn.isNull() && m_drawn.size() == px && m_drawn_part == part && m_drawn_turns == m_now.turns)
			return;
		const QRect up = kept(part);
		const double sx = (double)m_shown.width() / m_now.size.width(), sy = (double)m_shown.height() / m_now.size.height();
		const QRect of = QRectF(up.x() * sx, up.y() * sy, up.width() * sx, up.height() * sy).toAlignedRect().intersected(m_shown.rect());
		QImage img = of == m_shown.rect() ? m_shown : m_shown.copy(of);

		if (m_now.turns)
			img = img.transformed(QTransform().rotate(90 * m_now.turns));
		m_drawn = QPixmap::fromImage(img.scaled(px, Qt::IgnoreAspectRatio, Qt::SmoothTransformation));
		m_drawn_part = part;
		m_drawn_turns = m_now.turns;
	}
	/* WHICH EDGES A HAND AT `p` TAKES, or all of it from inside. A small frame keeps a middle
	 * to be moved by. */
	int grabbed(const QPointF &p) const
	{
		const QRectF f = on_screen(lying(m_now.frame));
		const double in_x = qMin((double)REACH_PX, f.width() / 3), in_y = qMin((double)REACH_PX, f.height() / 3);
		int on = 0;

		if (!f.adjusted(-REACH_PX, -REACH_PX, REACH_PX, REACH_PX).contains(p))
			return 0;
		on |= p.x() < f.left() + in_x ? LEFT : p.x() > f.right() - in_x ? RIGHT : 0;
		on |= p.y() < f.top() + in_y ? TOP : p.y() > f.bottom() - in_y ? BOTTOM : 0;
		return on ? on : MOVE;
	}
	/* `r` WITH THOSE EDGES MOVED, within the picture and no smaller than the least. */
	QRect moved(const QRect &r, int edges, const QPoint &by) const
	{
		const QSize in = whole();
		const int least_w = qMin(FZN_PICTURE_EDIT_LEAST, r.width()), least_h = qMin(FZN_PICTURE_EDIT_LEAST, r.height());
		int l = r.x(), t = r.y(), e = l + r.width(), b = t + r.height();

		if (edges == MOVE)
			return r.translated(qBound(-l, by.x(), in.width() - e), qBound(-t, by.y(), in.height() - b));
		if (edges & LEFT)
			l = qBound(0, l + by.x(), e - least_w);
		if (edges & RIGHT)
			e = qBound(l + least_w, e + by.x(), in.width());
		if (edges & TOP)
			t = qBound(0, t + by.y(), b - least_h);
		if (edges & BOTTOM)
			b = qBound(t + least_h, b + by.y(), in.height());
		return QRect(l, t, e - l, b - t);
	}
	/* AN ARROW: the frame or the last cover moved, or with Shift its right and lower edges;
	 * with Control by one pixel. Several of one kind after each other are one step. */
	void nudge(int dx, int dy, bool size, bool finely)
	{
		const QRect was = held();
		const int by = finely ? 1 : qMax(1, qRound(ARROW_PX / scale())), run = 1 + (m_covering ? 2 : 0) + (size ? 1 : 0);

		if (was.isEmpty())
			return;
		const QRect to = kept(moved(was, !size ? MOVE : dx ? RIGHT : BOTTOM, QPoint(dx * by, dy * by)));
		fzn_picture_steps now = m_now;
		(m_covering ? now.covers.last() : now.frame) = to;
		if (now == m_now)
			return;
		if (m_run == run) {
			m_now = now;
			changed();
		} else {
			step(now);
		}
		m_run = run;
		qtkit_announce(this, where());
	}
	QString where() const
	{
		const QRect r = held();

		return (m_covering ? QWidget::tr("Covered: %1 by %2, %3 from the left and %4 from the top.")
		                   : QWidget::tr("Kept: %1 by %2, %3 from the left and %4 from the top."))
		        .arg(r.width()).arg(r.height()).arg(r.x()).arg(r.y());
	}
	void put_cover(const QRect &c)
	{
		fzn_picture_steps to = m_now;

		to.covers << kept(c);
		step(to);
	}
	void step(const fzn_picture_steps &to)
	{
		m_run = 0;
		if (!(to == m_now)) {
			m_undo << m_now;
			m_now = to;
		}
		changed();
	}
	void changed()
	{
		update();
		if (m_changed)
			m_changed();
	}

	std::function<void()> m_changed;
	QImage m_shown; /* upright, smaller than the whole */
	fzn_picture_steps m_now, m_before;
	QVector<fzn_picture_steps> m_undo;
	QPixmap m_drawn;
	QRect m_drawn_part, m_new;
	int m_drawn_turns = 0, m_grab = 0, m_run = 0;
	QPointF m_from;
	bool m_covering = false;
};

/* A BUTTON AS WIDE AS ITS WORD: a style makes none narrower than 80 px, and seven of those with a
 * finger's height are three rows on a small phone, the last of them under the box. */
class fzn_word_button : public QPushButton {
public:
	using QPushButton::QPushButton;
	QSize sizeHint() const override
	{
		const QSize was = QPushButton::sizeHint();

		return QSize(qMin(was.width(), qMax(was.height(), fontMetrics().horizontalAdvance(text()) + 2 * fontMetrics().height())), was.height());
	}
	QSize minimumSizeHint() const override { return sizeHint(); }
};

class fzn_picture_edit : public QWidget {
public:
	explicit fzn_picture_edit(QWidget *parent = nullptr) : QWidget(parent)
	{
		auto *col = new QVBoxLayout(this);
		auto *row = new qtkit_flow_layout(nullptr, -1, -1, -1);

		fzn_no_margins(col);
		m_said = fzn_plain_label(this);
		m_said->setWordWrap(true);
		m_canvas = new fzn_picture_canvas(this);
		m_crop = new fzn_word_button(tr("Crop"), this);
		m_crop->setAccessibleName(tr("Choose the part of the picture to be sent"));
		m_cover = new fzn_word_button(tr("Cover"), this);
		m_cover->setAccessibleName(tr("Cover parts of the picture with black"));
		m_add = new fzn_word_button(tr("Add a cover"), this);
		m_add->setAccessibleName(tr("Add a black cover in the middle, to be moved with the arrow keys"));
		m_turn = new fzn_word_button(tr("Turn"), this);
		m_turn->setAccessibleName(tr("Turn the picture a quarter to the right"));
		m_undo = new fzn_word_button(tr("Undo"), this);
		m_undo->setAccessibleName(tr("Undo the last change to the picture"));
		m_done = new fzn_word_button(tr("Done"), this);
		m_done->setAccessibleName(tr("Use the picture as it is here"));
		m_cancel = new fzn_word_button(tr("Cancel"), this);
		m_cancel->setAccessibleName(tr("Leave the picture as it was"));
		for (QPushButton *b : { m_crop, m_cover }) {
			b->setCheckable(true);
			b->setAutoExclusive(true);
		}
		for (QPushButton *b : buttons())
			row->addWidget(b);
		col->addWidget(m_said);
		col->addWidget(m_canvas, 1);
		col->addLayout(row);
		connect(m_crop, &QPushButton::clicked, [this]() { m_canvas->cover(false); });
		connect(m_cover, &QPushButton::clicked, [this]() { m_canvas->cover(true); });
		connect(m_add, &QPushButton::clicked, [this]() {
			m_canvas->add_cover();
			/* WHERE THE ARROWS MOVE IT. */
			m_canvas->setFocus(Qt::OtherFocusReason);
		});
		connect(m_turn, &QPushButton::clicked, [this]() { m_canvas->turn(); });
		connect(m_undo, &QPushButton::clicked, [this]() { m_canvas->undo(); });
		connect(m_done, &QPushButton::clicked, [this]() { (void)done(); });
		connect(m_cancel, &QPushButton::clicked, [this]() { close_it(); });
		m_canvas->on_changed([this]() { say(); });
		hide();
	}

	void on_open(std::function<void(bool on)> open) { m_open = std::move(open); }
	/* DONE: the steps, one after another, and the new file made by them -- null where they come to
	 * nothing, and the picture as it was is to be sent. The page closes after. */
	void on_done(std::function<void(const QVector<fzn_picture_steps> &, fzn_picture_made *)> done) { m_tell = std::move(done); }
	/* WHAT COULD NOT BE DONE, in words. */
	void on_failed(std::function<void(const QString &)> failed) { m_failed = std::move(failed); }

	/* THE PICTURE AT `path`, `before` the steps done to it already. Read beside the window; where it
	 * cannot be changed after all, that is said and the page closes. False where it is not there. */
	bool open(const QString &path, const QVector<fzn_picture_steps> &before = {})
	{
		auto in = std::make_shared<QFile>(path);

		close_it();
		if (!fzn_open_picked(*in, QIODevice::ReadOnly))
			return false;
		m_name = qtkit_picked_name(path);
		m_bytes.clear();
		m_canvas->clear();
		show();
		if (m_open)
			m_open(true);
		say();
		m_canvas->setFocus(Qt::OtherFocusReason);
		return m_opening.start([in]() { return fzn_picture_open(*in, FZN_PICTURE_EDIT_SHOWN_PX); },
		                       [this, before](fzn_picture_opened &o) {
			                       if (!o.may) {
				                       fail(tr("This picture cannot be changed here."));
				                       return;
			                       }
			                       m_bytes = o.bytes;
			                       /* STEPS OF ANOTHER PICTURE, its file written over since, are not
			                        * this one's. */
			                       const bool same = !before.isEmpty() && before.last().size == o.got.size;
			                       m_canvas->set(o.got.image, same ? before : QVector<fzn_picture_steps>{ fzn_picture_steps::of(o.got.size) });
			                       m_first = m_canvas->steps();
			                       say();
			                       qtkit_announce(m_said, m_said->text());
		                       });
	}
	bool opened() const { return !isHidden(); }
	bool ready() const { return !m_bytes.isEmpty() && !m_making.running(); }
	bool making() const { return m_making.running(); }
	/* THERE ARE CHANGES that closing it lets go of. */
	bool changed() const { return opened() && !m_bytes.isEmpty() && !(m_canvas->steps() == m_first); }
	void close_it()
	{
		if (isHidden())
			return;
		m_opening.cancel();
		m_making.cancel();
		hide();
		m_bytes.clear();
		m_canvas->clear();
		if (m_open)
			m_open(false);
	}
	/* DONE PRESSED: made beside the window, which goes on answering. False while there is
	 * nothing to make it of. */
	bool done()
	{
		const fzn_picture_steps s = m_canvas->steps();
		const QVector<fzn_picture_steps> all = m_canvas->all();
		const QByteArray bytes = m_bytes;
		const QString name = m_name;

		if (!ready())
			return false;
		if (s == m_first) {
			close_it();
			return true;
		}
		if (s.none()) {
			m_tell(all, nullptr);
			close_it();
			return true;
		}
		(void)m_making.start([bytes, s, name]() { return fzn_picture_make(bytes, s, name); },
		                     [this, all](fzn_picture_made &made) {
			                     if (made.path.isEmpty()) {
				                     /* STILL HERE with all that was done to it: nothing goes
				                      * that was not asked for. */
				                     say();
				                     if (m_failed)
					                     m_failed(tr("The changed picture could not be made. Nothing was sent."));
				                     return;
			                     }
			                     m_tell(all, &made);
			                     close_it();
		                     });
		say();
		qtkit_announce(m_said, m_said->text());
		return true;
	}

	fzn_picture_canvas *canvas() const { return m_canvas; }
	QString said() const { return m_said->text(); }
	QList<QPushButton *> buttons() const { return { m_crop, m_cover, m_add, m_turn, m_undo, m_done, m_cancel }; }
	void set_least_height(int px)
	{
		for (QPushButton *b : buttons())
			b->setMinimumHeight(px);
	}

protected:
	void keyPressEvent(QKeyEvent *event) override
	{
		if (event->key() == Qt::Key_Escape || event->key() == Qt::Key_Back) {
			close_it();
			return;
		}
		QWidget::keyPressEvent(event);
	}

private:
	void fail(const QString &why)
	{
		close_it();
		if (m_failed)
			m_failed(why);
	}
	void say()
	{
		const bool on = ready(), covering = m_canvas->covering();
		const QSize left = fzn_size_turned(m_canvas->steps().frame.size(), m_canvas->steps().turns);

		m_canvas->setEnabled(on);
		for (QPushButton *b : { m_crop, m_cover, m_add, m_turn, m_done })
			b->setEnabled(on);
		m_undo->setEnabled(on && m_canvas->can_undo());
		m_add->setVisible(covering);
		m_crop->setChecked(!covering);
		m_cover->setChecked(covering);
		m_said->setText(making()           ? tr("Making the picture...")
		                : m_bytes.isEmpty() ? tr("Opening the picture...")
		                : covering          ? tr("Drag over what nobody is to see. It is sent as solid black.")
		                                    : tr("Drag the frame's corners to the part to be sent: %1 by %2 pixels.").arg(left.width()).arg(left.height()));
		m_canvas->setAccessibleDescription(
		        covering ? tr("Space adds a cover. The arrow keys move the last one, and with Shift they change its size.")
		                 : tr("The arrow keys move the frame, and with Shift they change its size."));
	}

	std::function<void(bool)> m_open;
	std::function<void(const QVector<fzn_picture_steps> &, fzn_picture_made *)> m_tell;
	std::function<void(const QString &)> m_failed;
	QLabel *m_said;
	fzn_picture_canvas *m_canvas;
	QPushButton *m_crop, *m_cover, *m_add, *m_turn, *m_undo, *m_done, *m_cancel;
	QString m_name;
	QByteArray m_bytes; /* the picture's file, as it was opened */
	fzn_picture_steps m_first;
	fzn_pool_job<fzn_picture_opened> m_opening;
	fzn_pool_job<fzn_picture_made> m_making;
};

#endif /* FZN_GUI_PICTURE_EDIT_H */
