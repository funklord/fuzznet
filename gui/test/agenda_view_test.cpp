/*
 * agenda_view_test -- the agenda as a widget, sec 1639, against a scripted
 * node behind the ask callback: a week from its Monday, each day that
 * holds something under its heading, an instant, a meeting with its end
 * and a whole day; the next week asked as its own window; a week with
 * nothing said so; a row opened handing its note's id to the host, a
 * heading opening nothing; an event's occurrence skipped, offered for an
 * event's row alone; and a node that does not answer.
 */

#include "../agenda_view.h"
#include "shot.h"

#include <QApplication>
#include <QListWidget>
#include <QLocale>
#include <QPushButton>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                     \
	do {                                                                                  \
		checks++;                                                                     \
		if (!(cond)) {                                                                \
			failures++;                                                           \
			fprintf(stderr, "  FAIL agenda_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                             \
	} while (0)

#define ID_A "aa00000000000000000000000000000000000000000000000000000000000001"
#define ID_B "bb00000000000000000000000000000000000000000000000000000000000002"
#define ID_C "cc00000000000000000000000000000000000000000000000000000000000003"
#define ID_D "dd00000000000000000000000000000000000000000000000000000000000004"

static int silent;
/* THE FIRST OF ITS NOTE'S TWO ROWS GONE (sec 2176). */
static int early_gone;
static char asked[160];
static char changed[160]; /* the last `set note` asked */

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	snprintf(asked, sizeof(asked), "%s", line);
	if (!strncmp(line, "set note ", 9))
		snprintf(changed, sizeof(changed), "%s", line);
	if (silent)
		return 0;
	if (early_gone && !strcmp(line, "list agenda 1893369600 1893974400 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 2 0 1893500100,1893503700,0,6," ID_B ",Lunch%%2c%%20Anna "
		                        "1893801600,1893888000,1,7," ID_A ",Rent\n");
	if (!strcmp(line, "list agenda 1893369600 1893974400 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 3 0 1893402000,1893402000,0,6," ID_A ",Early "
		                        "1893500100,1893503700,0,6," ID_B ",Lunch%%2c%%20Anna "
		                        "1893801600,1893888000,1,7," ID_A ",Rent\n");
	/* A LUNCH EVERY MONDAY AND THURSDAY, sec 2024: one note, two rows. */
	if (!strcmp(line, "list agenda 1894579200 1895184000 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 2 0 1894623300,1894626900,0,6," ID_B ",Lunch "
		                        "1894882500,1894886100,0,6," ID_B ",Lunch\n");
	if (!strcmp(line, "set note " ID_B " skip 1894882500") || !strcmp(line, "set note " ID_B " skip 1894623300"))
		return (size_t)snprintf(reply, cap, "ok\n");
	/* A BIRTHDAY, sec 1648: an address-book entry, type 5. */
	if (!strcmp(line, "list agenda 1898208000 1898812800 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 1898640000,1898726400,1,5," ID_A ",Ada\n");
	/* CALLED OFF, sec 1661: DAY 2 a meeting cancelled, 3 a whole day. */
	if (!strcmp(line, "list agenda 1898812800 1899417600 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 2 0 1898845200,1898848800,2,6," ID_A ",Standup "
		                        "1898985600,1899072000,3,6," ID_B ",Offsite\n");
	/* SKIP THIS ONE, sec 1670: the lunch repeats, the early one not. */
	if (!strcmp(line, "set note " ID_B " skip 1893500100"))
		return (size_t)snprintf(reply, cap, "ok\n");
	if (!strcmp(line, "set note " ID_A " skip 1893402000"))
		return (size_t)snprintf(reply, cap, "error the event does not repeat\n");
	/* CHANGE THIS ONE, sec 1684: the lunch made its own as event C. */
	if (!strcmp(line, "set note " ID_B " detach 1893500100"))
		return (size_t)snprintf(reply, cap, "ok " ID_C "\n");
	if (!strcmp(line, "set note " ID_A " detach 1893402000"))
		return (size_t)snprintf(reply, cap, "error the event does not repeat\n");
	/* CHANGE THIS AND LATER, sec 1685: the lunch split, its later ones D. */
	if (!strcmp(line, "set note " ID_B " split 1893500100"))
		return (size_t)snprintf(reply, cap, "ok " ID_D "\n");
	if (!strcmp(line, "set note " ID_A " split 1893402000"))
		return (size_t)snprintf(reply, cap, "error the first occurrence: that is every one\n");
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
	fzn_agenda_view v(node, nullptr);
	QString opened;

	v.set_open([&opened](const QString &id) { opened = id; });
	CHECK(v.show_week(QDate(2030, 1, 3)) && !strcmp(asked, "list agenda 1893369600 1893974400 0"),
	      "a Thursday's week was not asked from its Monday to the next");
	CHECK(v.rows()
	              == QStringList({ "Monday 31 December", "09:00  Early", "Tuesday 1 January",
	                               "12:15–13:15  Lunch, Anna", "Saturday 5 January", "All day  Rent" }),
	      "the week was not each day under its heading, an instant, a meeting with its end, a whole day");
	CHECK(v.week().contains(QStringLiteral("31 December 2029")), "the week was not named by its Monday");
	/* THE 3 CHOSEN KEPT ACROSS A REFRESH, sec 1732: a host refreshes the
	 * page shown every poll. */
	{
		QListWidget *kept = v.findChild<QListWidget *>();

		if (kept)
			kept->setCurrentRow(3);
		CHECK(kept && v.refresh() && kept->currentRow() == 3 && kept->currentItem()
		              && kept->currentItem()->isSelected(),
		      "a refresh dropped the row chosen");
		/* THE ONE CHOSEN, NOT ANOTHER OF ITS NOTE'S, sec 2024: Saturday's
		 * row shares its note's id with Monday's, and a refresh put the
		 * person on Monday's -- the next act then Monday's. */
		if (kept)
			kept->setCurrentRow(5);
		CHECK(kept && v.refresh() && kept->currentRow() == 5,
		      "a refresh moved the row chosen to another day of the same note");
		early_gone = 1;
		CHECK(kept && v.refresh() && kept->currentRow() == 3 && kept->currentItem()->text().contains("Rent")
		              && kept->currentItem()->isSelected(),
		      "the row chosen was let go as another day of the same note went");
		early_gone = 0;
		(void)v.refresh();
		if (kept)
			kept->setCurrentRow(-1);
	}
	CHECK(v.open_row(3) && opened == QStringLiteral(ID_B), "opening a row did not hand its note to the host");
	/* ONE TAP OPENS, sec 1651: a click opens the row once, and the
	 * activation a double click brings after it opens nothing more. */
	{
		QListWidget *list = v.findChild<QListWidget *>();
		int opens = 0;

		v.set_open([&opened, &opens](const QString &id) {
			opened = id;
			opens++;
		});
		opened.clear();
		if (list) {
			Q_EMIT list->itemClicked(list->item(1));
			Q_EMIT list->itemActivated(list->item(1));
		}
		CHECK(list && opened == QStringLiteral(ID_A) && opens == 1, "a tap did not open the row, once");
		v.set_open([&opened](const QString &id) { opened = id; });
	}
	opened.clear();
	CHECK(!v.open_row(0) && opened.isEmpty(), "a day's heading opened something");
	/* SKIP THIS ONE, sec 1670. */
	{
		QListWidget *list = v.findChild<QListWidget *>();
		QPushButton *skip = v.findChild<QPushButton *>(QStringLiteral("skip_occurrence"));

		CHECK(list && skip, "fixture: the list and Skip this one");
		if (list && skip) {
			list->setCurrentRow(3);
			CHECK(skip->isVisibleTo(&v), "an event's row did not offer Skip this one");
			list->setCurrentRow(5);
			CHECK(!skip->isVisibleTo(&v), "a task's row offered Skip this one");
			list->setCurrentRow(0);
			CHECK(!skip->isVisibleTo(&v), "a heading offered Skip this one");
		}
		asked[0] = '\0';
		CHECK(!v.skip_row(5) && !v.skip_row(0) && asked[0] == '\0', "a task's row or a heading asked to skip");
		CHECK(v.skip_row(3) && !strcmp(asked, "list agenda 1893369600 1893974400 0")
		              && v.status() == QStringLiteral("Skipped 12:15–13:15  Lunch, Anna on Tuesday 1 January."),
		      "the lunch was not skipped by its id and start, the week asked again and the skip said");
		/* THE ANSWER KEPT across the host's refresh, sec 1733. */
		CHECK(v.refresh() && v.status() == QStringLiteral("Skipped 12:15–13:15  Lunch, Anna on Tuesday 1 January."),
		      "a refresh dropped the answer to the skip");
		CHECK(!v.skip_row(1) && v.status() == QStringLiteral("Not skipped: the event does not repeat"),
		      "an event that does not repeat was not refused aloud");
	}
	/* CHANGE THIS ONE, sec 1684: offered as Skip is, the new event
	 * opened. */
	{
		QListWidget *list = v.findChild<QListWidget *>();
		QPushButton *change = v.findChild<QPushButton *>(QStringLiteral("change_occurrence"));

		CHECK(list && change, "fixture: the list and Change this one");
		if (list && change) {
			list->setCurrentRow(3);
			CHECK(change->isVisibleTo(&v), "an event's row did not offer Change this one");
			list->setCurrentRow(5);
			CHECK(!change->isVisibleTo(&v), "a task's row offered Change this one");
		}
		opened.clear();
		asked[0] = '\0';
		CHECK(!v.change_row(5) && !v.change_row(0) && asked[0] == '\0' && opened.isEmpty(),
		      "a task's row or a heading asked to change");
		CHECK(v.change_row(3) && opened == QStringLiteral(ID_C)
		              && !strcmp(asked, "list agenda 1893369600 1893974400 0"),
		      "the lunch was not made its own by its id and start, the new event opened and the week asked again");
		opened.clear();
		CHECK(!v.change_row(1) && opened.isEmpty()
		              && v.status() == QStringLiteral("Not changed: the event does not repeat"),
		      "an event that does not repeat was not refused aloud, or something opened");
		if (list && change) {
			list->setCurrentRow(3);
			opened.clear();
			change->click();
			CHECK(opened == QStringLiteral(ID_C), "the button did not change the chosen row");
		}
	}
	/* CHANGE THIS AND LATER, sec 1685: offered as Skip is, the new series
	 * opened. */
	{
		QListWidget *list = v.findChild<QListWidget *>();
		QPushButton *later = v.findChild<QPushButton *>(QStringLiteral("change_later"));

		CHECK(list && later, "fixture: the list and Change this and later");
		if (list && later) {
			list->setCurrentRow(3);
			CHECK(later->isVisibleTo(&v), "an event's row did not offer Change this and later");
			list->setCurrentRow(5);
			CHECK(!later->isVisibleTo(&v), "a task's row offered Change this and later");
		}
		opened.clear();
		asked[0] = '\0';
		CHECK(!v.change_later_row(5) && !v.change_later_row(0) && asked[0] == '\0' && opened.isEmpty(),
		      "a task's row or a heading asked to split");
		CHECK(v.change_later_row(3) && opened == QStringLiteral(ID_D)
		              && !strcmp(asked, "list agenda 1893369600 1893974400 0"),
		      "the lunch was not split at its id and start, the new series opened and the week asked again");
		opened.clear();
		CHECK(!v.change_later_row(1) && opened.isEmpty()
		              && v.status() == QStringLiteral("Not changed: the first occurrence: that is every one"),
		      "a split at the first was not refused aloud, or something opened");
		if (list && later) {
			list->setCurrentRow(3);
			opened.clear();
			later->click();
			CHECK(opened == QStringLiteral(ID_D), "the button did not split at the chosen row");
		}
	}
	CHECK(v.next_week() && !strcmp(asked, "list agenda 1893974400 1894579200 0") && v.rows().isEmpty()
	              && v.status() == QStringLiteral("Nothing this week."),
	      "the next week was not its own window, said empty");
	CHECK(v.previous_week() && v.rows().size() == 6, "back a week was not the first again");
	/* THURSDAY'S CHOSEN STAYS THURSDAY'S across a refresh, sec 2024: the
	 * note's id is both days', so the place was kept by it alone and the
	 * person put on Monday's -- and Skip this one skipped Monday. */
	{
		QListWidget *list = v.findChild<QListWidget *>();
		QPushButton *skip = v.findChild<QPushButton *>(QStringLiteral("skip_occurrence"));

		CHECK(v.show_week(QDate(2030, 1, 16)) && v.rows().size() == 4 && v.rows().value(3) == "12:15–13:15  Lunch",
		      "fixture: a lunch on Monday and Thursday");
		if (list && skip) {
			list->setCurrentRow(3);
			CHECK(v.refresh() && list->currentRow() == 3, "a refresh moved Thursday's lunch chosen to Monday's");
			skip->click();
			CHECK(!strcmp(changed, "set note " ID_B " skip 1894882500")
			              && v.status() == QStringLiteral("Skipped 12:15–13:15  Lunch on Thursday 17 January."),
			      "Skip this one, Thursday's chosen and the list refreshed, did not skip Thursday's");
		}
	}
	CHECK(v.show_week(QDate(2030, 3, 2)) && v.rows() == QStringList({ "Saturday 2 March", "All day  Ada's birthday" }),
	      "a birthday was not said as whose");
	CHECK(v.show_week(QDate(2030, 3, 9))
	              && v.rows()
	                         == QStringList({ "Monday 4 March", "09:00–10:00  Standup (cancelled)",
	                                          "Wednesday 6 March", "All day  Offsite (cancelled)" })
	              && v.findChild<QListWidget *>() && v.findChild<QListWidget *>()->item(1)->font().strikeOut()
	              && !v.findChild<QListWidget *>()->item(0)->font().strikeOut(),
	      "a cancelled meeting, or whole day, was not listed struck through and said so (sec 1661)");
	CHECK(v.findChild<QListWidget *>() && v.findChild<QListWidget *>()->wordWrap(), "a long title does not wrap (sec 1650)");
	/* A PHONE'S OWN CALENDARS, sec 1933: among fuzznet's by their times, named, and neither opened
	 * nor skipped; one of another week not shown; and the week with nothing of fuzznet's has them. */
	{
		qint64 asked_from = 0, asked_to = 0;

		v.set_outside([&asked_from, &asked_to](qint64 from, qint64 to) {
			asked_from = from;
			asked_to = to;
			fzn_outside_event dentist, gym, later;
			dentist.start = 1893488400; /* Tuesday 1 January 09:00 */
			dentist.end = 1893492000;
			dentist.title = QStringLiteral("Dentist");
			dentist.calendar = QStringLiteral("Personal");
			gym.start = 1893801600;
			gym.end = 1893888000;
			gym.all_day = true;
			gym.title = QStringLiteral("Gym");
			gym.calendar = QStringLiteral("Work");
			later.start = 1900000000;
			later.end = 1900003600;
			later.title = QStringLiteral("Not this week");
			return QList<fzn_outside_event>{ later, gym, dentist };
		});
		CHECK(v.show_week(QDate(2030, 1, 3)) && asked_from == 1893369600 && asked_to == 1893974400
		              && v.rows()
		                         == QStringList({ "Monday 31 December", "09:00  Early", "Tuesday 1 January",
		                                          "09:00–10:00  Dentist  (Personal)", "12:15–13:15  Lunch, Anna", "Saturday 5 January",
		                                          "All day  Rent", "All day  Gym  (Work)" }),
		      "a phone's own calendar is not among fuzznet's by its times, with its name");
		opened.clear();
		CHECK(!v.open_row(3) && opened.isEmpty() && !v.skip_row(3) && !v.change_row(3), "a phone's own event was opened or changed here");
		CHECK(v.show_week(QDate(2029, 12, 24)) && v.rows().isEmpty() && v.status() == "Nothing this week.", "a week empty is not said");
		v.set_outside(nullptr);
		(void)v.show_week(QDate(2030, 1, 3));
	}
	fzn_test_shot(&v, "agenda_view");
	silent = 1;
	CHECK(!v.refresh() && v.status() == QStringLiteral("The node did not answer."), "a silent node was not said");
	if (failures) {
		fprintf(stderr, "agenda_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("agenda_view_test: all %d checks passed\n", checks);
	return 0;
}
