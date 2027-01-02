/*
 * A VIEW AS A PERSON SEES IT, for the passes sec 1705 asks for: with
 * FZN_SHOT_DIR set, a view test saves its widget, holding the data its
 * scripted node gave it, as DIR/NAME-320.png at a cover screen's width and
 * DIR/NAME-wide.png at a desktop's, to be looked at. Unset, nothing is done,
 * so a test run is unchanged. The view is shown for the grab and hidden
 * again, and laid out at each width as a resize lays it out, its phone
 * layout included.
 */
#ifndef FZN_GUI_TEST_SHOT_H
#define FZN_GUI_TEST_SHOT_H

#include <qtkit/qtkit_announce.h>
#include <qtkit/qtkit_field.h>
#include <qtkit/qtkit_focus.h>
#include <qtkit/qtkit_style.h>

#include "unseen.h"

#include <QAbstractItemView>
#include <QAccessible>
#include <QApplication>
#include <QCalendarWidget>
#include <QCoreApplication>
#include <QFont>
#include <QHeaderView>
#include <QLabel>
#include <QLayout>
#include <QPalette>
#include <QPixmap>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QString>
#include <QStringList>
#include <QTableView>
#include <QWidget>

#include <memory>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* THE MENDS OF THE WHOLE PROGRAM that a host's qtkit_start() puts on, and that
 * these views now leave to it (secs 2045, 2187): Tab out of a table, a line the
 * program fills showing its beginning, a calendar's parts and a field's named; and the style its
 * windows are drawn with. Put on as each test's QApplication is
 * made, so a view is tried as fuzzypickles shows it. */
static void fzn_test_mends(void)
{
	QApplication *app = qobject_cast<QApplication *>(QCoreApplication::instance());

	if (!app)
		return;
	qtkit_tab_out_of_tables(*app);
	qtkit_show_beginnings(*app);
	qtkit_name_calendars(*app);
	qtkit_name_fields(*app);
	(void)qtkit_style::install(*app);
}
Q_COREAPP_STARTUP_FUNCTION(fzn_test_mends)

/* A DARK DESKTOP, or a dark phone with its words half as large again (`large`), while this
 * lives: the program's colours and font are put back after. */
struct fzn_test_dark {
	explicit fzn_test_dark(bool large = false) : m_palette(QApplication::palette()), m_font(QApplication::font())
	{
		QFont font = m_font;

		QApplication::setPalette(QPalette(QColor(49, 54, 59), QColor(35, 38, 41)));
		if (large)
			font.setPointSizeF(font.pointSizeF() * 1.5);
		QApplication::setFont(font);
	}
	~fzn_test_dark()
	{
		QApplication::setFont(m_font);
		QApplication::setPalette(m_palette);
	}
	fzn_test_dark(const fzn_test_dark &) = delete;
	fzn_test_dark &operator=(const fzn_test_dark &) = delete;

private:
	QPalette m_palette;
	QFont m_font;
};

/* A FINGER'S SIZES while this lives, as a phone's program has them (qtkit_set_touch):
 * made before the view it is for. There has to be a finger, or qtkit keeps a mouse's. */
struct fzn_test_touch {
	fzn_test_touch()
	{
		qtkit_set_finger(1);
		qtkit_set_touch(true);
	}
	~fzn_test_touch()
	{
		qtkit_set_touch(false);
		qtkit_set_finger(-1);
	}
	fzn_test_touch(const fzn_test_touch &) = delete;
	fzn_test_touch &operator=(const fzn_test_touch &) = delete;
};

/* AS COMPACT AS THE DESKTOP'S OWN PROGRAMS, sec 1876, asked of every view shown here, at a
 * desktop's size and with a mouse: no label with nothing to say keeps a line, no table's
 * rows are taller than their text wants, no button is wider than its words, and nothing is
 * a finger's size; and Tab moves on from every table and box to write in. What is not so
 * is said, and ends the test. */
static inline void fzn_test_compact(QWidget *view, const char *name)
{
	const QSize was = view->size();
	const bool shown = view->isVisible();
	QStringList wrong;

	view->resize(900, 680);
	view->show();
	QCoreApplication::processEvents();
	for (QLabel *l : view->findChildren<QLabel *>())
		if (l->isVisibleTo(view) && l->text().isEmpty() && l->pixmap(Qt::ReturnByValue).isNull() && l->height() > 1
		    && !l->minimumHeight()) /* a picture's place is kept for it */
			wrong << QStringLiteral("a label with nothing to say is %1 px tall").arg(l->height());
	for (QTableView *t : view->findChildren<QTableView *>())
		if (t->isVisibleTo(view) && !qobject_cast<QCalendarWidget *>(t->parentWidget()) && t->verticalHeader()->defaultSectionSize() > t->fontMetrics().height() + 8)
			wrong << QStringLiteral("the rows of \"%1\" are %2 px tall").arg(t->accessibleName()).arg(t->verticalHeader()->defaultSectionSize());
	for (QPushButton *b : view->findChildren<QPushButton *>()) {
		if (!b->isVisibleTo(view) || b->property("fzn_wide").toBool())
			continue;
		if (b->width() > b->sizeHint().width() + 8)
			wrong << QStringLiteral("the button \"%1\" is %2 px wide and wants %3").arg(b->text()).arg(b->width()).arg(b->sizeHint().width());
		if (b->height() > b->fontMetrics().height() + 20)
			wrong << QStringLiteral("the button \"%1\" is %2 px tall").arg(b->text()).arg(b->height());
	}
	/* A BOX THAT ONLY HOLDS OTHERS repeats the page's margin, met again at each depth. */
	for (QWidget *w : view->findChildren<QWidget *>()) {
		const QWidget *const up = w->parentWidget();

		if (w->isVisibleTo(view) && w->layout() && !strcmp(w->metaObject()->className(), "QWidget") && !w->isWindow()
		    && strcmp(up->metaObject()->className(), "QStackedWidget") != 0 && !up->objectName().startsWith(QLatin1String("qt_"))
		    && w->layout()->contentsMargins().top() > 0)
			wrong << QStringLiteral("a box at %1,%2 of %3 by %4 px repeats the margin").arg(w->x()).arg(w->y()).arg(w->width()).arg(w->height());
	}
	/* TAB MOVES ON from a table (qtkit_tab_out_of_tables, unless the table
	 * asks to go round by qtkit_tab_by_cell) and from a box to write in, so
	 * the keyboard reaches what comes after them (sec 2045). */
	for (QAbstractItemView *t : view->findChildren<QAbstractItemView *>())
		if (t->tabKeyNavigation() && !qobject_cast<QCalendarWidget *>(t->parentWidget()))
			wrong << QStringLiteral("Tab goes round the cells of a %1 \"%2\"")
			                 .arg(QLatin1String(t->metaObject()->className()), t->accessibleName());
	for (QPlainTextEdit *e : view->findChildren<QPlainTextEdit *>())
		if (!e->isReadOnly() && !e->tabChangesFocus())
			wrong << QStringLiteral("Tab is typed into \"%1\" and goes no further").arg(e->accessibleName());
	/* AND ON A FOLD'S COVER SCREEN, 320 px: a view that needs more scrolls sideways there
	 * (fuzzypickles, 2026-12-20, of a list as wide as its longest entry). */
	if (view->minimumSizeHint().width() > 320) {
		wrong << QStringLiteral("it needs %1 px of width, and a cover screen has 320").arg(view->minimumSizeHint().width());
		for (QWidget *w : view->findChildren<QWidget *>())
			if (w->isVisibleTo(view) && w->minimumSizeHint().width() > 298 && !w->layout())
				wrong << QStringLiteral("a %1 \"%2\" wants %3 px at the least")
				                 .arg(QLatin1String(w->metaObject()->className()), w->accessibleName()).arg(w->minimumSizeHint().width());
	}
	for (const QString &w : wrong)
		fprintf(stderr, "  FAIL %s, as a window 900 by 680: %s\n", name, w.toUtf8().constData());
	if (!wrong.isEmpty() && !getenv("FZN_COMPACT_SURVEY"))
		exit(1);
	view->resize(was);
	if (!shown)
		view->hide();
	QCoreApplication::processEvents();
}

/* WHAT A SCREEN READER WAS TOLD TO SAY: the words of each announcement raised since the
 * first call, which starts listening. Not QAccessible::Alert, which Qt passes on to no
 * screen reader on Linux or Android (sec 2045): a view raising one is heard by nobody, and
 * is not heard here either. */
static inline QStringList &fzn_test_heard_list()
{
	static QStringList heard;
	return heard;
}

static inline void fzn_test_hear(QAccessibleEvent *event)
{
	if (event->type() == QAccessible::Announcement)
		fzn_test_heard_list() << static_cast<QAccessibleAnnouncementEvent *>(event)->message();
}

static inline QStringList &fzn_test_heard()
{
	static bool listening;

	if (!listening) {
		listening = true;
		QAccessible::installUpdateHandler(fzn_test_hear);
	}
	return fzn_test_heard_list();
}

/* A VIEW WALKED AS PEOPLE HAVE IT, sec 2370: with FZN_WALK_DIR set, the view as it stands is saved as
 * DIR/NAME-WxH-SCALE[-rtl].png on a phone held up, one on its side and a desktop's window, with the
 * words as large as the program has them, 1.5 and 2 times that, and with the whole program mirrored.
 * FZN_WALK_ONLY keeps to the names that hold it. */
/* WHAT MAKES A PAGE WIDER THAN THE SCREEN: the innermost row, or the one part, that is. */
static inline void fzn_test_too_wide(QLayout *layout, int screen, const char *name, double scale)
{
	bool inner = false;
	QString parts;

	for (int i = 0; i < layout->count(); i++) {
		QLayoutItem *const item = layout->itemAt(i);
		QWidget *const w = item->widget();
		QLayout *const in = item->layout() ? item->layout() : w ? w->layout() : nullptr;

		if (item->isEmpty())
			continue;
		if (w)
			parts += QStringLiteral(" %1 \"%2\" %3,").arg(QString::fromUtf8(w->metaObject()->className()),
			                                              w->property("text").toString().isEmpty() ? w->accessibleName()
			                                                                                       : w->property("text").toString())
			                 .arg(item->minimumSize().width());
		if (item->minimumSize().width() <= screen - 24)
			continue;
		inner = in != nullptr;
		if (in)
			fzn_test_too_wide(in, screen, name, scale);
	}
	if (!inner)
		printf("wide %s at %g:%s\n", name, scale, parts.toUtf8().constData());
}

static inline void fzn_test_walk(QWidget *view, const char *name)
{
	const char *dir = getenv("FZN_WALK_DIR"), *only = getenv("FZN_WALK_ONLY");

	if (!view || !dir || !*dir || (only && !strstr(name, only)))
		return;
	const QSize was = view->size();
	const bool shown = view->isVisible();
	const QFont font = QApplication::font();
	const Qt::LayoutDirection way = QApplication::layoutDirection();

	for (const double scale : { 1.0, 1.5, 2.0 })
		for (const bool mirrored : { false, true }) {
			QFont big = font;

			if (big.pointSizeF() > 0)
				big.setPointSizeF(big.pointSizeF() * scale);
			else
				big.setPixelSize((int)(big.pixelSize() * scale));
			QApplication::setFont(big);
			QApplication::setLayoutDirection(mirrored ? Qt::RightToLeft : Qt::LeftToRight);
			for (const QSize &size : { QSize(320, 640), QSize(640, 360), QSize(900, 680) }) {
				view->resize(size);
				view->show();
				QCoreApplication::processEvents();
				/* ONCE MORE: one that is laid out otherwise where it is narrow was still laid out
				 * for the width before, and no narrower than that needs. */
				view->resize(size);
				QCoreApplication::processEvents();
				/* AS TALL AS IT IS GIVEN where a host scrolls it. */
				if (view->hasHeightForWidth() && view->minimumSizeHint().height() > size.height())
					view->resize(size.width(), qMax(size.height(), view->heightForWidth(view->width())));
				QCoreApplication::processEvents();
				const QString as = QStringLiteral("%1/%2-%3x%4-%5%6.png")
				                           .arg(QString::fromUtf8(dir), QString::fromUtf8(name))
				                           .arg(size.width()).arg(size.height()).arg(scale)
				                           .arg(mirrored ? QStringLiteral("-rtl") : QString());
				(void)view->grab().save(as);
				if (view->width() != size.width())
					printf("walk %s: %dx%d at %g became %dx%d\n", name, size.width(), size.height(), scale,
					       view->width(), view->height());
				if (view->width() > size.width() && view->layout())
					fzn_test_too_wide(view->layout(), size.width(), name, scale);
			}
		}
	QApplication::setLayoutDirection(way);
	QApplication::setFont(font);
	view->resize(was);
	if (!shown)
		view->hide();
	QCoreApplication::processEvents();
}

template <typename V> static inline void fzn_test_shot(V *view, const char *name)
{
	const char *dir = getenv("FZN_SHOT_DIR");

	if (!view)
		return;
	fzn_test_walk(view, name);
	fzn_test_compact(view, name);
	fzn_test_unseen(view, name);
	if (!dir || !*dir)
		return;
	const QSize was = view->size();
	const bool shown = view->isVisible();
	/* THE HEIGHT IT NEEDS AT 320 PX, where its rows wrap: a layout that
	 * says one, else its size hint, and a phone's screen at the least. */
	const int needed = view->hasHeightForWidth() ? view->heightForWidth(320) : view->sizeHint().height();
	const int height = needed > 480 ? needed : 480;

	view->resize(320, height);
	view->show();
	QCoreApplication::processEvents();
	(void)view->grab().save(QString::fromUtf8(dir) + QLatin1Char('/') + QString::fromUtf8(name) + "-320.png");
	/* AND AS TALL AS IT NEEDS AT A DESKTOP'S WIDTH: capped, a view with
	 * its expanders open squeezed its list to its least and read as a
	 * fault in the location view. */
	const int wide_needed = view->hasHeightForWidth() ? view->heightForWidth(900) : view->sizeHint().height();
	view->resize(900, wide_needed > 480 ? wide_needed : 480);
	QCoreApplication::processEvents();
	(void)view->grab().save(QString::fromUtf8(dir) + QLatin1Char('/') + QString::fromUtf8(name) + "-wide.png");
	view->resize(was);
	if (!shown)
		view->hide();
	QCoreApplication::processEvents();
}

/* A VIEW `make` MAKES, at a cover screen's, a phone on its side's and a desktop's size, light and
 * dark: NAME-WIDTHxHEIGHT[-dark].png. Made anew for each, as a view takes its colours as it is made. */
template <typename Make> static inline void fzn_test_shots(Make make, const char *name)
{
	const QString dir = qEnvironmentVariable("FZN_SHOT_DIR");

	if (dir.isEmpty())
		return;
	for (const bool dark : { false, true })
		for (const QSize &size : { QSize(320, 560), QSize(640, 360), QSize(900, 600) }) {
			const std::unique_ptr<fzn_test_dark> colours(dark ? new fzn_test_dark : nullptr);
			const std::unique_ptr<QWidget> view(make());

			view->resize(size);
			view->show();
			QCoreApplication::processEvents();
			(void)view->grab().save(QStringLiteral("%1/%2-%3x%4%5.png")
			                                .arg(dir, QString::fromUtf8(name))
			                                .arg(size.width())
			                                .arg(size.height())
			                                .arg(QLatin1String(dark ? "-dark" : "")));
		}
}

#endif /* FZN_GUI_TEST_SHOT_H */
