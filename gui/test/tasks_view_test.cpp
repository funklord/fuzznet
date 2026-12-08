/*
 * tasks_view_test -- the tasks as a widget, sec 1644, against a scripted
 * node behind the ask callback: the open tasks, a due day and none; the
 * done shown too; a row marked done asked of the node by its id, and a
 * done row marked not done again; a row opened handing its note's id to
 * the host; nothing to do said so; and a node that does not answer.
 */

#include "../tasks_view.h"
#include "shot.h"

#include <QApplication>
#include <QListWidget>
#include <QScrollBar>
#include <QLocale>
#include <QMouseEvent>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                    \
	do {                                                                                 \
		checks++;                                                                    \
		if (!(cond)) {                                                               \
			failures++;                                                          \
			fprintf(stderr, "  FAIL tasks_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                            \
	} while (0)

#define ID_A "aa00000000000000000000000000000000000000000000000000000000000001"
#define ID_B "bb00000000000000000000000000000000000000000000000000000000000002"
#define ID_C "cc00000000000000000000000000000000000000000000000000000000000003"

static int silent, empty, long_title;
static char asked[200], marked[200];

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	snprintf(asked, sizeof(asked), "%s", line);
	if (silent)
		return 0;
	if (!strncmp(line, "set note ", 9u)) {
		snprintf(marked, sizeof(marked), "%s", line);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (empty && !strncmp(line, "list tasks ", 11u))
		return (size_t)snprintf(reply, cap, "ok 0 0\n");
	if (long_title && !strcmp(line, "list tasks 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 -,0," ID_A
		                        ",0,Water%%20the%%20plants%%20on%%20the%%20balcony%%20before%%20the%%20weekend%%2c%%20and%%20the%%20kitchen\n");
	if (!strcmp(line, "list tasks 0"))
		return (size_t)snprintf(reply, cap, "ok 2 0 1893801600,0," ID_A ",0,Rent -,0," ID_B ",0,Fix%%20the%%20gate\n");
	if (!strcmp(line, "list tasks all 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 3 0 1893801600,0," ID_A ",0,Rent -,0," ID_B ",1,Fix%%20the%%20gate "
		                        "-,1," ID_C ",0,Taxes\n");
	return (size_t)snprintf(reply, cap, "error unknown\n");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	qputenv("TZ", "UTC"); /* a node's times read the same anywhere */
	QApplication app(argc, argv);
	QLocale::setDefault(QLocale(QLocale::English, QLocale::UnitedKingdom));
	fzn_tasks_view v(node, nullptr);
	QString opened;

	v.set_open([&opened](const QString &id) { opened = id; });
	CHECK(v.refresh() && !strcmp(asked, "list tasks 0"), "the open tasks were not asked");
	CHECK(v.rows() == QStringList({ "[ ] due Sat 5 Jan  Rent", "[ ] no due day  Fix the gate" }),
	      "the tasks were not each with its due day, or none, and its title");
	/* THE 1 CHOSEN KEPT ACROSS A REFRESH, sec 1732: a host refreshes the
	 * page shown every poll. */
	{
		QListWidget *kept = v.findChild<QListWidget *>();

		if (kept)
			kept->setCurrentRow(1);
		CHECK(kept && v.refresh() && kept->currentRow() == 1 && kept->currentItem()
		              && kept->currentItem()->isSelected(),
		      "a refresh dropped the row chosen");
		if (kept)
			kept->setCurrentRow(-1);
	}
	CHECK(v.open_row(1) && opened == QStringLiteral(ID_B), "opening a row did not hand its note to the host");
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
			Q_EMIT list->itemClicked(list->item(0));
			Q_EMIT list->itemActivated(list->item(0));
		}
		CHECK(list && opened == QStringLiteral(ID_A) && opens == 1, "a tap did not open the row, once");
		v.set_open([&opened](const QString &id) { opened = id; });
	}
	/* ITS BOX TICKED, sec 1652: the node asked, once the click is over,
	 * and the click that ticked it opens nothing. */
	{
		QListWidget *list = v.findChild<QListWidget *>();
		int opens = 0;

		v.set_open([&opened, &opens](const QString &id) {
			opened = id;
			opens++;
		});
		marked[0] = '\0';
		if (list && list->item(1)) {
			CHECK((list->item(1)->flags() & Qt::ItemIsUserCheckable) && list->item(1)->checkState() == Qt::Unchecked,
			      "a row has no box to tick");
			list->item(1)->setCheckState(Qt::Checked);
			Q_EMIT list->itemClicked(list->item(1));
		}
		QApplication::processEvents();
		CHECK(!strcmp(marked, "set note " ID_B " done") && opens == 0, "ticking a row's box did not mark it done, alone");
		v.set_open([&opened](const QString &id) { opened = id; });
	}
	CHECK(v.toggle_row(0) && !strcmp(marked, "set note " ID_A " done") && v.status() == QStringLiteral("Marked done."),
	      "marking a row done did not ask the node by its id");
	CHECK(v.show_done(true) && !strcmp(asked, "list tasks all 0") && v.rows().size() == 3
	              && v.rows().at(2) == QStringLiteral("[x] no due day  Taxes"),
	      "the done were not shown after the open");
	/* A SUBTASK UNDER ITS PARENT, sec 1669: indented, and said so. */
	{
		QListWidget *list = v.findChild<QListWidget *>();

		CHECK(v.rows().at(1) == QStringLiteral("[ ]    no due day  Fix the gate") && list && list->item(1)
		              && list->item(1)->data(Qt::AccessibleTextRole).toString()
		                         == QStringLiteral("Subtask, 1 down: no due day  Fix the gate")
		              && !list->item(0)->data(Qt::AccessibleTextRole).isValid(),
		      "a subtask was not indented under its parent, or not said to be one");
	}
	CHECK(v.toggle_row(2) && !strcmp(marked, "set note " ID_C " undone"), "a done row was not marked not done");
	CHECK(!v.toggle_row(7) && !v.open_row(7), "a row not there did something");
	CHECK(v.show_done(false) && !strcmp(asked, "list tasks 0") && v.rows().size() == 2, "the done were not hidden again");
	/* A LONG TITLE WRAPS AT A PHONE's WIDTH, sec 1650: no sideways scroll. */
	long_title = 1;
	v.resize(300, 400);
	v.show();
	CHECK(v.refresh(), "fixture: a long title");
	QApplication::processEvents();
	{
		QListWidget *list = v.findChild<QListWidget *>();

		CHECK(list && list->horizontalScrollBar()->maximum() == 0
		              && list->visualItemRect(list->item(0)).width() <= list->viewport()->width(),
		      "a long title ran past the edge at 300 px");
	}
	long_title = 0;
	/* THE BOX's FINGER TARGET, sec 1658: a tap 40 px in, past the box Qt
	 * draws but within a finger's 48, ticks it and opens nothing; one
	 * further in opens the row and ticks nothing (fuzzypickles,
	 * 2026-12-04). */
	CHECK(v.refresh(), "fixture: the list again");
	QApplication::processEvents();
	{
		QListWidget *list = v.findChild<QListWidget *>();
		int opens = 0;
		auto tap = [list](int x) {
			const QRect r = list->visualItemRect(list->item(0));
			const QPointF at(r.left() + x, r.center().y());
			QMouseEvent press(QEvent::MouseButtonPress, at, list->viewport()->mapToGlobal(at), Qt::LeftButton,
			                  Qt::LeftButton, Qt::NoModifier);
			QMouseEvent release(QEvent::MouseButtonRelease, at, list->viewport()->mapToGlobal(at), Qt::LeftButton,
			                    Qt::NoButton, Qt::NoModifier);

			QApplication::sendEvent(list->viewport(), &press);
			QApplication::sendEvent(list->viewport(), &release);
			QApplication::processEvents();
		};

		v.set_open([&opened, &opens](const QString &id) {
			opened = id;
			opens++;
		});
		marked[0] = '\0';
		CHECK(list && list->item(0) && list->item(0)->checkState() == Qt::Unchecked, "fixture: an open first row");
		if (list && list->item(0))
			tap(200);
		CHECK(!marked[0] && opens == 1 && opened == QStringLiteral(ID_A),
		      "a tap past the box's target did not open the row alone");
		if (list && list->item(0))
			tap(40);
		CHECK(!strcmp(marked, "set note " ID_A " done") && opens == 1,
		      "a tap 40 px into a row, within a finger's target for its box, did not tick it alone");
		v.set_open([&opened](const QString &id) { opened = id; });
	}
	fzn_test_shot(&v, "tasks_view");
	empty = 1;
	/* THE ANSWER KEPT across the host's refresh, sec 1733, until the
	 * person does something else. */
	CHECK(v.refresh() && v.rows().isEmpty() && v.status() == QStringLiteral("Marked done."),
	      "a refresh dropped the answer to the last act");
	CHECK(v.show_done(false) && v.rows().isEmpty() && v.status() == QStringLiteral("Nothing to do."),
	      "an empty list was not said");
	silent = 1;
	CHECK(!v.refresh() && v.status() == QStringLiteral("The node did not answer."), "a silent node was not said");
	if (failures) {
		fprintf(stderr, "tasks_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("tasks_view_test: all %d checks passed\n", checks);
	return 0;
}
