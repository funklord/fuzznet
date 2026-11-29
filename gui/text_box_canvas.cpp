/* A sticker's text box drawn on its art: text_box_canvas.h, sec 1568. */
#include "text_box_canvas.h"

#include <QMouseEvent>
#include <QPainter>
#include <QPen>

fzn_text_box_canvas::fzn_text_box_canvas(QWidget *parent) : QWidget(parent)
{
	setAccessibleName(tr("Text box on the sticker's art"));
	setAccessibleDescription(tr("Drag across the art to draw where the words go. The number "
	                            "fields beside it set the same box."));
	setMinimumSize(96, 96);
	setCursor(Qt::CrossCursor);
}

void fzn_text_box_canvas::set_art(const QImage &art)
{
	m_art = art;
	m_preview = QPixmap();
	updateGeometry();
	update();
}

void fzn_text_box_canvas::set_box(const QRect &box, int angle)
{
	m_box = box;
	m_angle = angle;
	update();
}

void fzn_text_box_canvas::set_preview(const QPixmap &preview)
{
	m_preview = preview;
	update();
}

void fzn_text_box_canvas::set_picking(bool picking)
{
	m_picking = picking;
	setCursor(picking ? Qt::PointingHandCursor : Qt::CrossCursor);
}

QSize fzn_text_box_canvas::sizeHint() const
{
	if (m_art.isNull())
		return QSize(160, 160);
	return m_art.size().scaled(QSize(240, 240), Qt::KeepAspectRatio).expandedTo(QSize(96, 96));
}

/* The art fitted to the widget and centred, its aspect kept. */
QRectF fzn_text_box_canvas::shown() const
{
	if (m_art.isNull())
		return QRectF();
	const QSizeF fit = QSizeF(m_art.size()).scaled(QSizeF(size()), Qt::KeepAspectRatio);
	return QRectF(QPointF((width() - fit.width()) / 2, (height() - fit.height()) / 2), fit);
}

QPoint fzn_text_box_canvas::to_art(const QPoint &p) const
{
	const QRectF r = shown();
	if (r.isEmpty())
		return QPoint();
	const qreal x = (p.x() - r.left()) * m_art.width() / r.width();
	const qreal y = (p.y() - r.top()) * m_art.height() / r.height();
	return QPoint(qBound(0, qRound(x), m_art.width()), qBound(0, qRound(y), m_art.height()));
}

QPoint fzn_text_box_canvas::from_art(const QPoint &p) const
{
	const QRectF r = shown();
	if (r.isEmpty())
		return QPoint();
	return QPoint(qRound(r.left() + p.x() * r.width() / m_art.width()),
	              qRound(r.top() + p.y() * r.height() / m_art.height()));
}

void fzn_text_box_canvas::paintEvent(QPaintEvent *)
{
	QPainter p(this);
	const QRectF r = shown();

	if (r.isEmpty()) {
		p.drawText(rect(), Qt::AlignCenter | Qt::TextWordWrap, tr("no art to draw the box on"));
		return;
	}
	p.setRenderHint(QPainter::SmoothPixmapTransform);
	if (!m_preview.isNull())
		p.drawPixmap(r, m_preview, QRectF(m_preview.rect()));
	else
		p.drawImage(r, m_art);
	const QRect box = m_dragging ? m_dragged : m_box;
	if (box.isEmpty())
		return;
	const QRect on(from_art(box.topLeft()), from_art(box.topLeft() + QPoint(box.width(), box.height())));
	/* Turned about its centre as the chat turns it; level while dragging. */
	const QRectF local(-on.width() / 2.0, -on.height() / 2.0, on.width() - 1, on.height() - 1);
	p.translate(QRectF(on).center());
	if (!m_dragging && m_angle)
		p.rotate(m_angle);
	/* Dashed in two colours, so it shows on light art and dark. */
	p.setPen(QPen(Qt::white, 1, Qt::SolidLine));
	p.drawRect(local);
	p.setPen(QPen(Qt::black, 1, Qt::DashLine));
	p.drawRect(local);
}

/* The box between two corners, as an origin and a size: QRect's two-point
 * form counts both corners in, which makes every drawn box a pixel too big. */
static QRect between(const QPoint &a, const QPoint &b)
{
	return QRect(QPoint(qMin(a.x(), b.x()), qMin(a.y(), b.y())), QSize(qAbs(a.x() - b.x()), qAbs(a.y() - b.y())));
}

void fzn_text_box_canvas::mousePressEvent(QMouseEvent *event)
{
	if (m_art.isNull() || event->button() != Qt::LeftButton)
		return;
	const QPoint at = to_art(event->position().toPoint());
	if (m_picking) {
		set_picking(false);
		const QPoint px(qMin(at.x(), m_art.width() - 1), qMin(at.y(), m_art.height() - 1));
		if (m_colour_picked)
			m_colour_picked(m_art.pixelColor(px));
		return;
	}
	m_dragging = true;
	m_from = at;
	m_dragged = QRect();
}

void fzn_text_box_canvas::mouseMoveEvent(QMouseEvent *event)
{
	if (!m_dragging)
		return;
	m_dragged = between(m_from, to_art(event->position().toPoint()));
	update();
}

void fzn_text_box_canvas::mouseReleaseEvent(QMouseEvent *event)
{
	if (!m_dragging || event->button() != Qt::LeftButton)
		return;
	m_dragging = false;
	const QRect drawn = between(m_from, to_art(event->position().toPoint()));
	/* A click without a drag draws nothing: a box has to have room. */
	if (drawn.width() < 2 || drawn.height() < 2) {
		update();
		return;
	}
	m_box = drawn;
	update();
	if (m_box_drawn)
		m_box_drawn(m_box);
}
