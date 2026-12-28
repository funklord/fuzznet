/*
 * The other end's screen, looked at: fuzznet sec 2182. Whole at first, as
 * large as there is room for, and never larger than it is; closer with the
 * wheel, two fingers, a double press or the buttons, about the place pointed
 * at, and moved about by a drag or the arrow keys. Past its own size each of
 * its pixels is a square, so that a letter stays sharp.
 *
 * THE PICTURE IS ASKED FOR as it is drawn (`source`) and not kept, since the
 * one it comes from is drawn into for every tile that arrives.
 *
 * NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_SCREEN_VIEW_H
#define FZN_GUI_SCREEN_VIEW_H

#include <QImage>
#include <QPointF>
#include <QWidget>

#include <functional>

class QLabel;
class QPushButton;

/* THE CLOSEST: a pixel of the screen this many of the window's. */
#define FZN_SCREEN_VIEW_CLOSEST 8.0

class fzn_screen_view : public QWidget {
public:
	explicit fzn_screen_view(std::function<QImage()> source, QWidget *parent = nullptr);

	/* THE PICTURE CHANGED: drawn again, and whole where its size is another. */
	void changed();

	/* HOW CLOSE: the window's pixels to one of the screen's. `whole` is as
	 * large as fits, followed as the window's size changes. */
	double scale() const;
	bool whole() const { return m_scale <= 0; }
	void show_whole();
	/* CLOSER BY `by`, or further, what is at `about` staying where it is. */
	void closer(double by, const QPointF &about);
	void move_by(const QPointF &by);
	/* WHERE in the screen the canvas's point `at` is. */
	QPointF screen_at(const QPointF &at) const;
	QWidget *canvas() const { return m_canvas; }
	QSize screen_size() const { return m_size; }

protected:
	bool eventFilter(QObject *who, QEvent *event) override;
	void keyPressEvent(QKeyEvent *event) override;

private:
	void settle();
	void say();
	void paint();

	std::function<QImage()> m_source;
	QWidget *m_canvas;
	QPushButton *m_further, *m_whole, *m_closer;
	QLabel *m_said;
	QSize m_size;
	double m_scale = 0; /* 0 the whole of it */
	QPointF m_corner;   /* of the screen, at the canvas's */
	bool m_dragging = false;
	QPointF m_drag_at;
};

#endif /* FZN_GUI_SCREEN_VIEW_H */
