/*
 * gui/contrast.h -- colours a person can read whatever palette the desktop or
 * the phone hands over, sec 1755.
 *
 * A palette promises that its Text reads on its Base and little else. A view
 * that draws words on a ground it made itself measures them here: WCAG 2's
 * contrast, 1 to 21, of which FZN_CONTRAST_LEAST is what its level AA asks of
 * words of any size.
 *
 * Header-only, with no Q_OBJECT.
 */
#ifndef FZN_GUI_CONTRAST_H
#define FZN_GUI_CONTRAST_H

#include <QColor>
#include <QFont>
#include <QPalette>
#include <QString>

#include <cmath>

#define FZN_CONTRAST_LEAST 4.5

inline double fzn_luminance(const QColor &c)
{
	const auto part = [](double v) { return v <= 0.04045 ? v / 12.92 : std::pow((v + 0.055) / 1.055, 2.4); };

	return 0.2126 * part(c.redF()) + 0.7152 * part(c.greenF()) + 0.0722 * part(c.blueF());
}

inline double fzn_contrast(const QColor &a, const QColor &b)
{
	const double x = fzn_luminance(a), y = fzn_luminance(b);

	return (qMax(x, y) + 0.05) / (qMin(x, y) + 0.05);
}

/* `share` hundredths of `b` in `a`. */
inline QColor fzn_mixed(const QColor &a, const QColor &b, int share)
{
	return QColor((a.red() * (100 - share) + b.red() * share) / 100,
	              (a.green() * (100 - share) + b.green() * share) / 100,
	              (a.blue() * (100 - share) + b.blue() * share) / 100);
}

/* `ink` AS IT READS ON `ground`: itself where it does, else moved toward
 * black or white, whichever stands out more there, until it does. One of
 * the two always reaches FZN_CONTRAST_LEAST. */
inline QColor fzn_readable(const QColor &ink, const QColor &ground)
{
	const QColor white(Qt::white), black(Qt::black);
	const QColor far = fzn_contrast(white, ground) >= fzn_contrast(black, ground) ? white : black;

	for (int share = 0; share < 100; share += 10) {
		const QColor c = fzn_mixed(ink, far, share);

		if (fzn_contrast(c, ground) >= FZN_CONTRAST_LEAST)
			return c;
	}
	return far;
}

/* WORDS SHOWN DIMMER THAN THE REST that are still to be read -- a member out
 * of touch, a badge gone stale, how old a position is: the palette's
 * disabled `ink`, made to read on `ground` and, for an item view's rows, on
 * its alternate rows too. The disabled colour itself is about 1.9 to 1 on a
 * light palette, which says "not to be used" and is not meant to be read
 * (fuzzypickles' a11y walk). */
inline QColor fzn_dim(const QPalette &pal, QPalette::ColorRole ink = QPalette::Text,
                      QPalette::ColorRole ground = QPalette::Base)
{
	QColor c = fzn_readable(pal.color(QPalette::Disabled, ink), pal.color(QPalette::Active, ground));

	if (ground == QPalette::Base)
		c = fzn_readable(c, pal.color(QPalette::Active, QPalette::AlternateBase));
	return c;
}

/* A BUBBLE'S COLOURS: its fill, its words, and the small line beneath. This
 * user's is the palette's highlight mixed into what the log is drawn on, as
 * much of it as leaves the words well read, so it is a tint of a light log
 * and of a dark one alike. It was the highlight made lighter, which in a dark
 * palette put light words on a light ground. */
/* A BUBBLE'S TIME AND DELIVERY WORD, smaller than its words. A PIXEL-SIZED
 * FONT SMALLER BY ITS PIXELS (fuzzypickles' Android walk, item 10): Android
 * sizes its fonts in pixels, scaled by the person's font scale, and these
 * were set at 8 points whatever the scale. */
static inline QFont fzn_bubble_small_font(QFont f)
{
	if (f.pointSizeF() > 0)
		f.setPointSizeF(f.pointSizeF() * 0.85);
	else if (f.pixelSize() > 0)
		f.setPixelSize(f.pixelSize() * 85 / 100 > 0 ? f.pixelSize() * 85 / 100 : 1);
	else
		f.setPointSizeF(8.0);
	return f;
}

struct fzn_bubble_colours {
	QColor fill, ink, small;

	fzn_bubble_colours(const QPalette &pal, bool in)
	{
		const QColor text = pal.color(QPalette::Text), base = pal.color(QPalette::Base);

		fill = in ? pal.color(QPalette::AlternateBase) : base;
		/* ROOM FOR THE SMALL LINE, dimmer than the words: 7, not the least. */
		for (int share = 45; !in && share >= 10; share -= 5) {
			fill = fzn_mixed(base, pal.color(QPalette::Highlight), share);
			if (fzn_contrast(text, fill) >= 7.0)
				break;
		}
		ink = fzn_readable(text, fill);
		small = fzn_readable(pal.color(QPalette::Disabled, QPalette::Text), fill);
	}
};

/* A BUTTON'S STYLE SHEET, white words on `ground`, a colour as "#188038", whatever the palette.
 * ITS BORDER IS NAMED: with none, the style draws its own frame and shades the ground lighter, and
 * a green white reads on at 5.0 to 1 did not reach FZN_CONTRAST_LEAST. The focus is on the border,
 * as a sheet of one's own draws no other. */
inline QString fzn_solid_button(const QString &ground)
{
	return QStringLiteral("QPushButton { background: %1; color: white; border: 3px solid %1; border-radius: 6px; }"
	                      "QPushButton:focus { border-color: palette(window-text); }")
	        .arg(ground);
}

#endif
