/*
 * A message or name sticker's art with its text box over it, for the
 * sticker editor (fuzznet sec 1568, from fuzzypickles' text_box_canvas: the
 * holder, 2026-10-24, editor support for the custom text stickers). The box
 * was four numbers, which is guessing pixels; here it is drawn on the art by
 * dragging, and the numbers follow.
 *
 * Everything the canvas says is in the ART's pixels -- the main rendition's,
 * which is the space the box is defined in -- whatever size it is shown at.
 *
 * A click while picking samples the art's colour under it instead, which is
 * how a fill is taken from a LINE sign so the placeholder asterisks are
 * covered by the sign's own white, with no colour dialog.
 *
 * The number fields beside it stay, for a keyboard and a screen reader: this
 * is the pointer's way in, not the only one.
 *
 * NO Q_OBJECT AND THEREFORE NO moc, as every view here: what it tells is
 * told through the callbacks below.
 */
#ifndef FZN_GUI_TEXT_BOX_CANVAS_H
#define FZN_GUI_TEXT_BOX_CANVAS_H

#include <QColor>
#include <QImage>
#include <QPixmap>
#include <QPoint>
#include <QRect>
#include <QWidget>

#include <functional>

class fzn_text_box_canvas : public QWidget {
public:
	explicit fzn_text_box_canvas(QWidget *parent = nullptr);

	/* The main rendition, at its own size; a null image shows nothing. */
	void set_art(const QImage &art);
	/* The box, in the art's pixels, and its turn about its centre in
	 * degrees clockwise; an empty rect draws none. A drag draws a level box
	 * and the turn stays as it was. */
	void set_box(const QRect &box, int angle = 0);
	/* What the words would look like, drawn in place of the bare art, or a
	 * null pixmap for the art alone. The same size as the art. */
	void set_preview(const QPixmap &preview);
	/* The next click samples a colour instead of starting a box. */
	void set_picking(bool picking);
	bool picking() const { return m_picking; }
	QRect box() const { return m_box; }
	const QImage &art() const { return m_art; }

	/* A box drawn by dragging, in the art's pixels. */
	void on_box_drawn(std::function<void(const QRect &box)> drawn) { m_box_drawn = std::move(drawn); }
	/* A colour sampled from the art while picking. */
	void on_colour_picked(std::function<void(const QColor &colour)> picked) { m_colour_picked = std::move(picked); }

	/* Where a point on the widget falls in the art's pixels, clamped to it:
	 * public so a test can drive the canvas through its own coordinates. */
	QPoint to_art(const QPoint &widget_point) const;
	QPoint from_art(const QPoint &art_point) const;

protected:
	void paintEvent(QPaintEvent *) override;
	void mousePressEvent(QMouseEvent *event) override;
	void mouseMoveEvent(QMouseEvent *event) override;
	void mouseReleaseEvent(QMouseEvent *event) override;
	QSize sizeHint() const override;

private:
	QRectF shown() const; /* where the art is drawn in the widget */
	QImage m_art;
	QPixmap m_preview;
	QRect m_box;
	int m_angle = 0;
	bool m_picking = false;
	bool m_dragging = false;
	QPoint m_from;
	QRect m_dragged;
	std::function<void(const QRect &box)> m_box_drawn;
	std::function<void(const QColor &colour)> m_colour_picked;
};

#endif /* FZN_GUI_TEXT_BOX_CANVAS_H */
