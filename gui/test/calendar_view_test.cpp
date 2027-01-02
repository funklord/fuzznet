/*
 * calendar_view_test -- the calendar as a widget, sec 1654, against a
 * scripted node behind the ask callback: a day's month asked from its
 * first to the next month's; the days holding something in bold, those of
 * a trip lasting three days and of a conference begun the month before
 * each marked; a day chosen listing what it holds, a birthday by whose,
 * with no second ask; the next month asked as its own window; a row
 * opened, by one tap once; and a node that does not answer.
 */

#include "../calendar_view.h"
#include "../compact.h"
#include "shot.h"
#include "font_scale.h"

#include <qtkit/qtkit_style.h>

#include <QApplication>
#include <QTableView>
#include <QHeaderView>
#include <QAbstractSpinBox>
#include <QAbstractItemView>
#include <QAbstractButton>
#include <QCalendarWidget>
#include <QListWidget>
#include <QPushButton>
#include <QLocale>
#include <QTextCharFormat>

#include <stdio.h>
#include <string.h>

static int checks, failures, asks;

#define CHECK(cond, what)                                                                       \
	do {                                                                                    \
		checks++;                                                                       \
		if (!(cond)) {                                                                  \
			failures++;                                                             \
			fprintf(stderr, "  FAIL calendar_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                               \
	} while (0)

#define ID_A "aa00000000000000000000000000000000000000000000000000000000000001"
#define ID_B "bb00000000000000000000000000000000000000000000000000000000000002"
#define ID_C "cc00000000000000000000000000000000000000000000000000000000000003"

static int silent;
static char asked[160];

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	snprintf(asked, sizeof(asked), "%s", line);
	asks++;
	if (silent)
		return 0;
	/* JANUARY 2030, in UTC: a conference from noon on 30 December to ten
	 * on 2 January; an instant on the 1st; a trip the 10th to the 12th,
	 * whole days; Ada's birthday on the 20th. */
	if (!strcmp(line, "list agenda 1893456000 1896134400 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 5 0 1893326400,1893578400,0,6," ID_A ",Conference "
		                        "1893488400,1893488400,0,6," ID_B ",Early "
		                        "1894233600,1894492800,1,6," ID_C ",Trip "
		                        "1895097600,1895184000,1,5," ID_A ",Ada "
		                        "1895562000,1895565600,2,6," ID_B ",Dentist\n");
	if (!strncmp(line, "list agenda ", 12u))
		return (size_t)snprintf(reply, cap, "ok 0 0\n");
	return (size_t)snprintf(reply, cap, "error unknown\n");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	qputenv("TZ", "UTC"); /* a node's times read the same anywhere */
	QApplication app(argc, argv);
	QLocale::setDefault(QLocale(QLocale::English, QLocale::UnitedKingdom));
	fzn_calendar_view v(node, nullptr);
	QString opened;

	v.set_open([&opened](const QString &id) { opened = id; });
	CHECK(v.show_day(QDate(2030, 1, 11)) && !strcmp(asked, "list agenda 1893456000 1896134400 0"),
	      "a day's month was not asked from its first to the next month's");
	CHECK(v.marked()
	              == QList<QDate>({ QDate(2030, 1, 1), QDate(2030, 1, 2), QDate(2030, 1, 10), QDate(2030, 1, 11),
	                                QDate(2030, 1, 12), QDate(2030, 1, 20) }),
	      "the days holding something were not each marked, a trip's every day, a conference's in this month");
	CHECK(v.chosen() == QDate(2030, 1, 11) && v.rows() == QStringList({ "All day  Trip" }),
	      "the day chosen did not list the trip it falls in");
	CHECK(v.findChild<QCalendarWidget *>()
	              && v.findChild<QCalendarWidget *>()->dateTextFormat(QDate(2030, 1, 10)).fontWeight() == QFont::Bold
	              && v.findChild<QCalendarWidget *>()->dateTextFormat(QDate(2030, 1, 9)).fontWeight() != QFont::Bold,
	      "a day holding something was not bold, or one holding nothing was");
	asks = 0;
	if (v.findChild<QCalendarWidget *>())
		v.findChild<QCalendarWidget *>()->setSelectedDate(QDate(2030, 1, 1));
	CHECK(asks == 0 && v.rows() == QStringList({ "12:00–10:00  Conference", "09:00  Early" }),
	      "choosing another day of the month asked again, or did not list what it holds");
	/* THE ROW SOMEBODY IS AT, sec 2450, stays theirs as the day is read again. */
	if (QListWidget *day = v.findChild<QListWidget *>()) {
		day->setCurrentRow(1);
		CHECK(v.refresh() && day->currentRow() == 1, "a look at the same day let go of the row chosen");
	}
	if (v.findChild<QCalendarWidget *>())
		v.findChild<QCalendarWidget *>()->setSelectedDate(QDate(2030, 1, 20));
	CHECK(v.rows() == QStringList({ "All day  Ada's birthday" }), "a birthday was not said as whose");
	/* CALLED OFF, sec 1661: the 25th's cancelled visit is no mark on the
	 * month (the marked days above), but is listed on its day, struck. */
	if (v.findChild<QCalendarWidget *>())
		v.findChild<QCalendarWidget *>()->setSelectedDate(QDate(2030, 1, 25));
	CHECK(v.rows() == QStringList({ "09:00–10:00  Dentist (cancelled)" }) && v.findChild<QListWidget *>()
	              && v.findChild<QListWidget *>()->item(0)->font().strikeOut()
	              && v.findChild<QCalendarWidget *>()->dateTextFormat(QDate(2030, 1, 25)).fontWeight() != QFont::Bold,
	      "a cancelled visit marked its day, or was not listed struck through and said so");
	if (v.findChild<QCalendarWidget *>())
		v.findChild<QCalendarWidget *>()->setSelectedDate(QDate(2030, 1, 20));
	CHECK(v.open_row(0) && opened == QStringLiteral(ID_A), "opening a row did not hand its note to the host");
	/* ONE TAP OPENS, sec 1651. */
	{
		QListWidget *list = v.findChild<QListWidget *>();
		int opens = 0;

		v.set_open([&opened, &opens](const QString &id) {
			opened = id;
			opens++;
		});
		opened.clear();
		if (list && list->count()) {
			Q_EMIT list->itemClicked(list->item(0));
			Q_EMIT list->itemActivated(list->item(0));
		}
		CHECK(list && opened == QStringLiteral(ID_A) && opens == 1, "a tap did not open the row, once");
	}
	if (v.findChild<QCalendarWidget *>())
		v.findChild<QCalendarWidget *>()->setSelectedDate(QDate(2030, 1, 21));
	CHECK(v.rows().isEmpty() && v.status() == QStringLiteral("Nothing on this day."), "an empty day was not said");
	if (v.findChild<QCalendarWidget *>())
		v.findChild<QCalendarWidget *>()->setCurrentPage(2030, 2);
	CHECK(!strcmp(asked, "list agenda 1896134400 1898553600 0") && v.marked().isEmpty(),
	      "turning to the next month did not ask for it as its own window");
	CHECK(!v.open_row(9), "a row not there opened something");
	/* NEW EVENT ON THIS DAY, sec 1682: offered once the host takes it, and
	 * handing it the day chosen. */
	{
		QPushButton *add = v.findChild<QPushButton *>(QStringLiteral("new_event_on_day"));
		QDate made;

		CHECK(add && !add->isVisibleTo(&v) && !v.new_event(), "New event on this day offered with no host to take it");
		v.set_new_event([&made](const QDate &day) { made = day; });
		if (add && add->isVisibleTo(&v))
			add->click();
		CHECK(add && add->isVisibleTo(&v) && made == v.chosen() && made.isValid(),
		      "New event on this day did not hand the host the day chosen");
	}
	/* THE MONTH TURNED BY THE VIEW's OWN BUTTONS, sec 1680: Qt's bar,
	 * whose menu is a popup that aborts the app under TalkBack, hidden. */
	CHECK(v.findChild<QCalendarWidget *>() && !v.findChild<QCalendarWidget *>()->isNavigationBarVisible(),
	      "Qt's navigation bar, with its popup menu, is shown (sec 1357)");
	CHECK(v.month() == QStringLiteral("February 2030"), "the month shown is not named");
	CHECK(v.previous_month() && !strcmp(asked, "list agenda 1893456000 1896134400 0")
	              && v.month() == QStringLiteral("January 2030"),
	      "Previous month did not ask for January as its own window");
	{
		QPushButton *next = nullptr;

		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == QStringLiteral("Next month") && b->isVisibleTo(&v))
				next = b;
		if (next)
			next->click();
		CHECK(next && !strcmp(asked, "list agenda 1896134400 1898553600 0")
		              && v.month() == QStringLiteral("February 2030"),
		      "the Next month button did not turn to February");
	}
	CHECK(v.findChild<QListWidget *>() && v.findChild<QListWidget *>()->wordWrap(), "a long title does not wrap (sec 1650)");
	/* A PHONE'S OWN CALENDARS, sec 1933: the 15th marked for one, listed by its time with its
	 * calendar's name, among fuzznet's on the 1st, and opened by nobody here. */
	{
		v.set_outside([](qint64 from, qint64 to) {
			(void)from;
			(void)to;
			fzn_outside_event yoga, call;
			yoga.start = 1894698000; /* Tuesday 15 January 2030, 09:00 */
			yoga.end = 1894701600;
			yoga.title = QStringLiteral("Yoga");
			yoga.calendar = QStringLiteral("Personal");
			call.start = 1893484800; /* the 1st, 08:00 */
			call.end = 1893484800;
			call.title = QStringLiteral("Call home");
			call.calendar = QStringLiteral("Family");
			return QList<fzn_outside_event>{ yoga, call };
		});
		CHECK(v.show_day(QDate(2030, 1, 15)) && v.marked().contains(QDate(2030, 1, 15)) && v.rows() == QStringList({ "09:00–10:00  Yoga  (Personal)" }),
		      "a phone's own event is not marked, or not listed with its calendar");
		opened.clear();
		CHECK(!v.open_row(0) && opened.isEmpty(), "a phone's own event was opened here");
		CHECK(v.show_day(QDate(2030, 1, 1)) && v.rows() == QStringList({ "12:00–10:00  Conference", "08:00  Call home  (Family)", "09:00  Early" }),
		      "a phone's own event is not among fuzznet's by its time");
		v.set_outside(nullptr);
	}
	/* AT A PHONE'S FONT SCALE 1.5, 412 px wide, nothing scrolls sideways
	 * (fuzzypickles' walk). */
	{
		QStringList wide;
		const int width = fzn_test_width_at_scale(&v, 1.5, 412, &wide);

		CHECK(width <= 412, "at font scale 1.5 the view is wider than a 412 px phone");
		if (width > 412)
			fprintf(stderr, "  %d px; alone wider: %s\n", width, qPrintable(wide.join(QStringLiteral(", "))));
	}
	fzn_test_shot(&v, "calendar_view");
	/* NO WIDER THAN A 320 px SCREEN at a finger's size (sec 2187). */
	{
		const fzn_test_touch touch;
		fzn_calendar_view finger([](void *, const char *, char *, size_t) -> size_t { return 0; }, nullptr);
		CHECK(finger.minimumSizeHint().width() <= 320, "at a finger's size the view is wider than a 320 px screen");
	}
	silent = 1;
	CHECK(!v.refresh() && v.status() == QStringLiteral("The node did not answer."), "a silent node was not said");
	/* A SCREEN READER's NAMES, as qtty_render_test asks of every view: no
	 * input of the month's unnamed, no two buttons spoken alike. */
	{
		QStringList unnamed, spoken;
		int twice = 0;

		for (QWidget *c : v.findChildren<QWidget *>()) {
			/* QT's OWN BAR over the month is never shown (sec 1680), so
			 * nobody is told of its buttons beside the view's own. */
			if (c->parentWidget()->objectName() == QLatin1String("qt_calendar_navigationbar")
			    && !c->isVisibleTo(&v))
				continue;
			if (qobject_cast<QHeaderView *>(c) || qobject_cast<QAbstractSpinBox *>(c->parentWidget())
			    || qobject_cast<QAbstractItemView *>(c->parentWidget()))
				continue;
			if ((qobject_cast<QAbstractSpinBox *>(c) || qobject_cast<QAbstractItemView *>(c))
			    && c->accessibleName().isEmpty())
				unnamed << QString::fromLatin1(c->metaObject()->className());
			if (auto *b = qobject_cast<QAbstractButton *>(c)) {
				const QString said = b->accessibleName().isEmpty() ? b->text() : b->accessibleName();

				twice += spoken.contains(said);
				spoken << said;
			}
		}
		CHECK(unnamed.isEmpty() && twice == 0, "the month left an input unnamed, or spoke two buttons alike");
	}
	/* A DAY A FINGER CAN HIT on a phone, sec 1748, and as Qt has it else. */
	{
		auto *grid = v.findChild<QTableView *>(QStringLiteral("qt_calendar_calendarview"));
		auto *month = v.findChild<QCalendarWidget *>();
		int phone = 0, rows = 0, turned = 0, desk = 0;

		qtkit_set_finger(1);
		v.show();
		v.resize(411, 914);
		QApplication::processEvents();
		phone = grid ? grid->rowHeight(3) : 0;
		rows = v.findChild<QListWidget *>()->height();
		qtkit_set_finger(-1);
		fzn_test_shot(&v, "calendar_view_phone");
		qtkit_set_finger(1);
		v.resize(411, 914);
		QApplication::processEvents();
		v.resize(411, 460);
		QApplication::processEvents();
		turned = v.height();
		v.resize(900, 914);
		QApplication::processEvents();
		desk = month->height();
		CHECK(phone >= 44 && rows >= 3 * 48, "a day on a phone is too short for a finger, or the day's rows have no room");
		CHECK(turned <= 460, "the month would not shrink on a phone turned sideways");
		CHECK(desk <= month->sizeHint().height() + 2, "the month grew on a desk");
		/* AND UNDER A MOUSE in a narrow window, sec 1876. */
		qtkit_set_finger(-1);
		v.resize(411, 914);
		QApplication::processEvents();
		CHECK(month->height() <= month->sizeHint().height() + 2, "a mouse in a narrow window gets a finger's days");
	}
	if (failures) {
		fprintf(stderr, "calendar_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("calendar_view_test: all %d checks passed\n", checks);
	return 0;
}
