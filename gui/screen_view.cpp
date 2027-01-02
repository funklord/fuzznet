/* The other end's screen, looked at: screen_view.h, fuzznet sec 2182. */
#include "screen_view.h"
#include "compact.h"
#include "plain_label.h"
#include "tab_as_read.h"

#include <QEvent>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QNativeGestureEvent>
#include <QPainter>
#include <QPinchGesture>
#include <QPushButton>
#include <QVBoxLayout>
#include <QWheelEvent>

#include <cmath>

/* ONE PRESS of a button, or a notch of the wheel. */
#define CLOSER_BY 1.5
#define WHEEL_BY 1.25
#define KEY_MOVES 80

fzn_screen_view::fzn_screen_view(std::function<QImage()> source, QWidget *parent)
    : QWidget(parent), m_source(std::move(source))
{
	m_canvas = new QWidget(this);
	m_canvas->setObjectName(QStringLiteral("screen_view_canvas"));
	m_canvas->setAccessibleName(tr("The other end's screen"));
	m_canvas->setMinimumSize(160, 90);
	m_canvas->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
	m_canvas->setAttribute(Qt::WA_OpaquePaintEvent);
	m_canvas->installEventFilter(this);
	m_canvas->grabGesture(Qt::PinchGesture);
	m_further = new QPushButton(tr("Further"), this);
	m_whole = new QPushButton(tr("Whole"), this);
	m_closer = new QPushButton(tr("Closer"), this);
	m_further->setObjectName(QStringLiteral("screen_view_further"));
	m_whole->setObjectName(QStringLiteral("screen_view_whole"));
	m_closer->setObjectName(QStringLiteral("screen_view_closer"));
	m_said = fzn_plain_label(this);
	m_said->setToolTip(tr("How large it is drawn, of its own size"));
	m_said->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
	auto *col = new QVBoxLayout(this);
	fzn_no_margins(col);
	col->addWidget(m_canvas, 1);
	auto *row = new QHBoxLayout;
	row->addWidget(m_further);
	row->addWidget(m_whole);
	row->addWidget(m_closer);
	row->addWidget(m_said, 1);
	col->addLayout(row);
	const auto middle = [this]() { return QPointF(m_canvas->width() / 2.0, m_canvas->height() / 2.0); };
	connect(m_closer, &QPushButton::clicked, [this, middle]() { closer(CLOSER_BY, middle()); });
	connect(m_further, &QPushButton::clicked, [this, middle]() { closer(1 / CLOSER_BY, middle()); });
	connect(m_whole, &QPushButton::clicked, [this]() { show_whole(); });
	setFocusPolicy(Qt::StrongFocus);
	say();
	fzn_tab_as_read(this);
}

/* AS LARGE AS FITS, and no larger than it is. */
static double fitting(const QSize &screen, const QSize &room)
{
	if (screen.isEmpty() || room.isEmpty())
		return 1;
	return qMin(1.0, qMin((double)room.width() / screen.width(), (double)room.height() / screen.height()));
}

double fzn_screen_view::scale() const { return m_scale > 0 ? m_scale : fitting(m_size, m_canvas->size()); }

void fzn_screen_view::changed()
{
	const QSize now = m_source ? m_source().size() : QSize();

	if (now != m_size) {
		m_size = now;
		m_scale = 0;
		settle();
	}
	m_canvas->update();
}

void fzn_screen_view::show_whole()
{
	m_scale = 0;
	settle();
}

void fzn_screen_view::closer(double by, const QPointF &about)
{
	const double least = fitting(m_size, m_canvas->size()), was = scale();
	const double now = qBound(least, was * by, qMax(least, FZN_SCREEN_VIEW_CLOSEST));
	const QPointF held = screen_at(about);

	if (m_size.isEmpty() || !(by > 0))
		return;
	/* AS SMALL AS THE WHOLE OF IT IS the whole, and follows the window. */
	m_scale = now <= least * 1.001 ? 0 : now;
	m_corner = held - about / scale();
	settle();
}

void fzn_screen_view::move_by(const QPointF &by)
{
	m_corner -= by / scale();
	settle();
}

QPointF fzn_screen_view::screen_at(const QPointF &at) const { return m_corner + at / scale(); }

/* NO FURTHER THAN ITS EDGES, and in the middle where there is room to spare. */
void fzn_screen_view::settle()
{
	const double s = scale();
	const auto within = [s](double corner, int screen, int room) {
		const double seen = room / s;

		return seen >= screen ? (screen - seen) / 2 : qBound(0.0, corner, screen - seen);
	};

	m_corner = QPointF(within(m_corner.x(), m_size.width(), m_canvas->width()),
	                   within(m_corner.y(), m_size.height(), m_canvas->height()));
	say();
	m_canvas->update();
}

void fzn_screen_view::say()
{
	m_further->setEnabled(!whole());
	m_whole->setEnabled(!whole());
	m_closer->setEnabled(!m_size.isEmpty() && scale() < FZN_SCREEN_VIEW_CLOSEST);
	m_said->setText(m_size.isEmpty() ? QString() : tr("%1 %").arg(qRound(scale() * 100)));
}

void fzn_screen_view::paint()
{
	QPainter p(m_canvas);
	const QImage picture = m_source ? m_source() : QImage();
	const double s = scale();

	p.fillRect(m_canvas->rect(), Qt::black);
	if (picture.isNull())
		return;
	/* SMOOTHED WHERE SHRUNK, so that no thin line is dropped. */
	p.setRenderHint(QPainter::SmoothPixmapTransform, s < 1);
	const QRectF from(m_corner, QSizeF(m_canvas->width() / s, m_canvas->height() / s));
	const QRectF seen = from.intersected(QRectF(QPointF(0, 0), QSizeF(picture.size())));
	p.drawImage(QRectF((seen.topLeft() - m_corner) * s, seen.size() * s), picture, seen);
}

bool fzn_screen_view::eventFilter(QObject *who, QEvent *event)
{
	if (who != m_canvas)
		return QWidget::eventFilter(who, event);
	switch (event->type()) {
	case QEvent::Paint:
		paint();
		return true;
	case QEvent::Resize:
		settle();
		return false;
	case QEvent::Wheel: {
		QWheelEvent *w = static_cast<QWheelEvent *>(event);

		if (w->angleDelta().y())
			closer(std::pow(WHEEL_BY, w->angleDelta().y() / 120.0), w->position());
		w->accept();
		return true;
	}
	case QEvent::Gesture: {
		QGestureEvent *g = static_cast<QGestureEvent *>(event);

		if (QPinchGesture *pinch = static_cast<QPinchGesture *>(g->gesture(Qt::PinchGesture))) {
			/* TWO FINGERS move it as they go, and are no drag of one. */
			m_dragging = false;
			closer(pinch->scaleFactor(), m_canvas->mapFromGlobal(pinch->centerPoint()));
			if (pinch->changeFlags() & QPinchGesture::CenterPointChanged)
				move_by(pinch->centerPoint() - pinch->lastCenterPoint());
			g->accept(pinch);
			return true;
		}
		return false;
	}
	case QEvent::NativeGesture: {
		QNativeGestureEvent *n = static_cast<QNativeGestureEvent *>(event);

		if (n->gestureType() != Qt::ZoomNativeGesture)
			return false;
		closer(1 + n->value(), n->position());
		return true;
	}
	case QEvent::MouseButtonPress: {
		QMouseEvent *e = static_cast<QMouseEvent *>(event);

		if (e->button() != Qt::LeftButton)
			return false;
		setFocus(Qt::MouseFocusReason);
		m_dragging = true;
		m_drag_at = e->position();
		return true;
	}
	case QEvent::MouseMove:
		if (m_dragging) {
			const QPointF at = static_cast<QMouseEvent *>(event)->position();

			move_by(at - m_drag_at);
			m_drag_at = at;
		}
		return true;
	case QEvent::MouseButtonRelease:
		m_dragging = false;
		return true;
	case QEvent::MouseButtonDblClick: {
		const QPointF at = static_cast<QMouseEvent *>(event)->position();

		/* TO ITS OWN SIZE where pressed, or twice that where it is that
		 * already; and back. */
		m_dragging = false;
		if (whole())
			closer(scale() < 0.999 ? 1 / scale() : 2, at);
		else
			show_whole();
		return true;
	}
	default:
		return false;
	}
}

void fzn_screen_view::keyPressEvent(QKeyEvent *event)
{
	const QPointF middle(m_canvas->width() / 2.0, m_canvas->height() / 2.0);

	switch (event->key()) {
	case Qt::Key_Plus:
	case Qt::Key_Equal:
		closer(CLOSER_BY, middle);
		return;
	case Qt::Key_Minus:
		closer(1 / CLOSER_BY, middle);
		return;
	case Qt::Key_0:
		show_whole();
		return;
	case Qt::Key_Left:
		move_by(QPointF(KEY_MOVES, 0));
		return;
	case Qt::Key_Right:
		move_by(QPointF(-KEY_MOVES, 0));
		return;
	case Qt::Key_Up:
		move_by(QPointF(0, KEY_MOVES));
		return;
	case Qt::Key_Down:
		move_by(QPointF(0, -KEY_MOVES));
		return;
	default:
		QWidget::keyPressEvent(event);
	}
}
