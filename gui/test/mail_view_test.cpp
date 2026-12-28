/*
 * mail_view_test -- the mail as a widget, sec 1653, against a scripted
 * node behind the ask callback: every mail newest first, its date in local
 * time, its sender and its subject, a missing one said so; a filter by a
 * sender and a subject, case aside, and cleared; a row opened handing its
 * note's id to the host; no mail said so; and a node that does not answer.
 * Read and unread, sec 1693: an unread row bold and said so, opening it
 * marks it read, the button marks it back, and the status counts them.
 */

#include "../mail_view.h"
#include "find_keys.h"
#include "shot.h"

#include <QApplication>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QScrollBar>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int checks, failures;

#define CHECK(cond, what)                                                                   \
	do {                                                                                \
		checks++;                                                                   \
		if (!(cond)) {                                                              \
			failures++;                                                         \
			fprintf(stderr, "  FAIL mail_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                           \
	} while (0)

#define ID_A "aa00000000000000000000000000000000000000000000000000000000000001"
#define ID_B "bb00000000000000000000000000000000000000000000000000000000000002"
#define ID_C "cc00000000000000000000000000000000000000000000000000000000000003"

static int silent, empty, refuse_marks;
static char asked[160];

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	snprintf(asked, sizeof(asked), "%s", line);
	if (silent)
		return 0;
	if (empty && !strncmp(line, "list mail ", 10u))
		return (size_t)snprintf(reply, cap, "ok 0 0\n");
	if (!strncmp(line, "set mail ", 9u) || !strncmp(line, "set note ", 9u))
		return (size_t)snprintf(reply, cap, refuse_marks ? "error no\n" : "ok\n");
	/* IN CONVERSATIONS, sec 1662: Bo's answer under Anna's lunch. */
	if (!strcmp(line, "list mail threads 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 3 0 " ID_A ",1733313600,0,1,0,Anna,Lunch " ID_B ",1733400000,1,0,0,Bo,Re%%3a%%20Lunch " ID_C
		                        ",1733213700,0,1,0,Grace%%20Hopper,Old\n");
	if (!strcmp(line, "list mail 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 3 0 " ID_A ",1733313600,0,0,Anna,Lunch " ID_B
		                        ",1733213700,1,1,Grace%%20Hopper,R%%c3%%a4kning " ID_C ",0,0,0,,\n");
	return (size_t)snprintf(reply, cap, "error unknown\n");
}

/* MANY MAIL, sec 2016: `many_total` of them, the node's pages of 50 as a
 * text node's would be, each asked recorded. */
static size_t many_total;
static QStringList many_asked;

static size_t many(void *ctx, const char *line, char *reply, size_t cap)
{
	unsigned from = 0;
	QByteArray out;

	(void)ctx;
	many_asked << QString::fromUtf8(line);
	if (!strcmp(line, "get mail unread"))
		return (size_t)snprintf(reply, cap, "ok 7\n");
	if (sscanf(line, "list mail %u", &from) != 1)
		return (size_t)snprintf(reply, cap, "error unknown\n");
	if (from > many_total)
		return (size_t)snprintf(reply, cap, "malformed past the last mail\n");
	out = "ok " + QByteArray::number((qulonglong)many_total) + ' ' + QByteArray::number(from);
	for (size_t i = from; i < many_total && i < from + 50u; i++) {
		char id[65];

		snprintf(id, sizeof(id), "%064zx", i + 1u);
		out += ' ' + QByteArray(id) + ',' + QByteArray::number(1733313600LL - (long long)i * 60) + ",1,0,P"
		       + QByteArray::number((qulonglong)i) + ",S" + QByteArray::number((qulonglong)i);
	}
	return (size_t)snprintf(reply, cap, "%s\n", out.constData());
}

static bool many_asked_from(unsigned from)
{
	return many_asked.contains(QStringLiteral("list mail %1").arg(from));
}

/* A PAGE AT A TIME, sec 2016: 450 mail, the first 200 asked, the rest by
 * Show more and by scrolling to the end, a refresh asking for as many as
 * are shown, and a filter said to search only those. */
static void test_a_page_at_a_time(void)
{
	many_total = 450;
	fzn_mail_view v(many, nullptr);
	QPushButton *more = nullptr;

	for (QPushButton *b : v.findChildren<QPushButton *>())
		if (b->text().startsWith(QStringLiteral("Show")))
			more = b;
	v.resize(400, 300);
	v.show();
	CHECK(v.refresh() && v.rows().size() == (int)FZN_MAIL_VIEW_PAGE && many_asked_from(150) && !many_asked_from(200),
	      "450 mail were read at once, not a page of them");
	CHECK(v.status() == QStringLiteral("200 of 450 shown. 7 unread.") && more && more->isVisibleTo(&v)
	              && more->text() == QStringLiteral("Show 200 more"),
	      "what is not shown was not said, or Show more not offered");
	many_asked.clear();
	if (more)
		more->click();
	CHECK(v.rows().size() == 400 && many_asked_from(200) && !many_asked_from(0) && !many_asked_from(400)
	              && v.rows().value(200) == QStringLiteral("2024-12-04 08:40  P200  S200"),
	      "Show more did not add the next page, from where the shown end");
	CHECK(v.status() == QStringLiteral("400 of 450 shown. 7 unread.") && more->text() == QStringLiteral("Show 50 more"),
	      "the count after a page was not said");
	/* SCROLLED TO THE END, the rest. */
	{
		QListWidget *list = v.findChild<QListWidget *>();

		QApplication::processEvents();
		if (list)
			list->verticalScrollBar()->setValue(list->verticalScrollBar()->maximum());
		CHECK(list && v.rows().size() == 450 && !more->isVisibleTo(&v), "scrolled to the end, the rest did not come");
	}
	many_asked.clear();
	CHECK(v.refresh() && v.rows().size() == 450 && !many_asked_from(450),
	      "a refresh did not ask again for as many as were shown");
	/* A FILTER SEARCHES WHAT IS SHOWN, and says so while there is more. */
	{
		fzn_mail_view w(many, nullptr);

		CHECK(w.refresh(), "fixture: a second view");
		w.filter(QStringLiteral("P42"));
		CHECK(w.rows().size() == 1 && w.status().endsWith(QStringLiteral("Only those shown are searched: Show more for the rest.")),
		      "a filter over a page did not say it searched only that page");
		/* FEWER MAIL THAN WERE SHOWN, between two pages: asked again. */
		many_total = 100;
		CHECK(w.more() && w.rows().size() == 1 && !w.status().contains(QStringLiteral("Only those")),
		      "fewer mail between two pages were not asked again");
	}
}

int main(int argc, char **argv)
{
	/* THE DATES AS UTC, so the rows read the same on every machine. */
	setenv("TZ", "UTC", 1);
	tzset();
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_mail_view v(node, nullptr);
	QString opened;

	v.set_open([&opened](const QString &id) { opened = id; });
	CHECK(v.refresh() && !strcmp(asked, "list mail 0"), "the mail was not asked");
	CHECK(v.rows()
	              == QStringList({ "2024-12-04 12:00  Anna  Lunch",
	                               QString::fromUtf8("\xe2\x9a\x91 2024-12-03 08:15  Grace Hopper  R\xc3\xa4kning"),
	                               "(no date)  (no sender)  (no subject)" }),
	      "the mail was not each its date, its sender and its subject, in the order given");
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
	/* READ AND UNREAD, sec 1693. */
	{
		QListWidget *list = v.findChild<QListWidget *>();
		QPushButton *mark = v.findChild<QPushButton *>();

		CHECK(list && v.row_unread(0) && !v.row_unread(1) && v.row_unread(2) && list->item(0)->font().bold()
		              && !list->item(1)->font().bold()
		              && list->item(0)->data(Qt::AccessibleTextRole).toString()
		                         == QStringLiteral("Unread: 2024-12-04 12:00  Anna  Lunch")
		              && !list->item(1)->data(Qt::AccessibleTextRole).toString().startsWith(QStringLiteral("Unread")),
		      "an unread row was not bold and said so, or a read one was");
		CHECK(v.status() == QStringLiteral("2 unread."), "what is unread was not counted");
		asked[0] = '\0';
		CHECK(v.open_row(1) && opened == QStringLiteral(ID_B) && asked[0] == '\0',
		      "opening a read row did not hand its note to the host, or marked it again");
		CHECK(v.open_row(0) && opened == QStringLiteral(ID_A) && !strcmp(asked, "set mail " ID_A " read")
		              && !v.row_unread(0) && !list->item(0)->font().bold() && v.status() == QStringLiteral("1 unread."),
		      "opening an unread row did not mark it read");
		list->setCurrentRow(0);
		CHECK(mark && mark->isEnabled() && mark->text() == QStringLiteral("Mark unread"),
		      "the button did not offer to mark a read row unread");
		if (mark)
			mark->click();
		CHECK(!strcmp(asked, "set mail " ID_A " unread") && v.row_unread(0) && list->item(0)->font().bold()
		              && mark && mark->text() == QStringLiteral("Mark read") && v.status() == QStringLiteral("2 unread."),
		      "the button did not mark the row unread");
		refuse_marks = 1;
		CHECK(!v.mark_row(0, true) && v.row_unread(0), "a mark the node refused was drawn as taken");
		CHECK(v.open_row(0) && opened == QStringLiteral(ID_A), "a refused mark kept the mail shut");
		refuse_marks = 0;
		CHECK(v.mark_row(0, false) && v.status() == QStringLiteral("2 unread."), "a mark already so was counted twice");
	}
	/* FLAGGED, sec 1698: the flag's mark, said, and the button. */
	{
		QListWidget *list = v.findChild<QListWidget *>();
		QPushButton *flag = nullptr;

		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == QStringLiteral("Flag") || b->text() == QStringLiteral("Unflag"))
				flag = b;
		CHECK(list && v.row_flagged(1) && !v.row_flagged(0)
		              && list->item(1)->data(Qt::AccessibleTextRole).toString()
		                         == QString::fromUtf8("Flagged: 2024-12-03 08:15  Grace Hopper  R\xc3\xa4kning"),
		      "a flagged row not marked and said so");
		list->setCurrentRow(1);
		CHECK(flag && flag->isEnabled() && flag->text() == QStringLiteral("Unflag"), "the button did not offer to unflag");
		if (flag)
			flag->click();
		CHECK(!strcmp(asked, "set note " ID_B " unpin") && !v.row_flagged(1)
		              && v.rows().value(1) == QString::fromUtf8("2024-12-03 08:15  Grace Hopper  R\xc3\xa4kning")
		              && flag && flag->text() == QStringLiteral("Flag"),
		      "the button did not unflag the row");
		CHECK(v.flag_row(0, true) && !strcmp(asked, "set note " ID_A " pin") && v.row_flagged(0)
		              && list->item(0)->data(Qt::AccessibleTextRole).toString()
		                         == QStringLiteral("Unread, flagged: 2024-12-04 12:00  Anna  Lunch"),
		      "an unread row flagged not said as both");
		refuse_marks = 1;
		CHECK(!v.flag_row(0, false) && v.row_flagged(0), "a flag the node refused drawn as taken");
		refuse_marks = 0;
		CHECK(v.refresh(), "fixture: asked again");
	}
	/* ONLY WHAT IS UNREAD, sec 1695: the mail just opened stays until the
	 * next refresh. */
	v.set_unread_only(true);
	CHECK(v.rows() == QStringList({ "2024-12-04 12:00  Anna  Lunch", "(no date)  (no sender)  (no subject)" }),
	      "unread only showed a read mail");
	CHECK(v.open_row(0) && !v.row_unread(0) && v.rows().size() == 2, "the mail just opened vanished");
	v.filter(QStringLiteral("anna"));
	CHECK(v.rows().size() == 1, "unread only and a filter did not both hold");
	v.filter(QString());
	v.set_unread_only(false);
	CHECK(v.rows().size() == 3, "every mail not shown again");
	CHECK(v.refresh(), "fixture: asked again");
	/* ONE TAP OPENS, sec 1651. */
	{
		QListWidget *list = v.findChild<QListWidget *>();
		int opens = 0;

		v.set_open([&opened, &opens](const QString &id) {
			opened = id;
			opens++;
		});
		opened.clear();
		if (list) {
			Q_EMIT list->itemClicked(list->item(2));
			Q_EMIT list->itemActivated(list->item(2));
		}
		CHECK(list && opened == QStringLiteral(ID_C) && opens == 1, "a tap did not open the row, once");
		v.set_open([&opened](const QString &id) { opened = id; });
	}
	v.filter(QStringLiteral("grace"));
	CHECK(v.rows().size() == 1 && v.rows()[0].contains(QStringLiteral("Grace Hopper")),
	      "a filter by sender, case aside, kept others");
	v.filter(QStringLiteral("LUNCH"));
	CHECK(v.rows() == QStringList({ "2024-12-04 12:00  Anna  Lunch" }), "a filter by subject kept others");
	CHECK(v.refresh() && v.rows().size() == 1, "a refresh dropped the filter");
	v.filter(QString());
	CHECK(v.rows().size() == 3, "a cleared filter did not show every mail again");
	/* A ROW HIDDEN IS NOT ACTED ON, sec 2202, and is chosen again once seen. */
	{
		QListWidget *list = v.findChild<QListWidget *>();
		QList<QPushButton *> acts;

		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text().startsWith(QStringLiteral("Mark ")) || b->text() == QStringLiteral("Flag")
			    || b->text() == QStringLiteral("Unflag"))
				acts << b;
		if (list)
			list->setCurrentRow(0);
		CHECK(acts.size() == 2 && acts[0]->isEnabled() && acts[1]->isEnabled(), "fixture: a mail chosen");
		v.filter(QStringLiteral("grace"));
		asked[0] = '\0';
		for (QPushButton *b : acts) {
			CHECK(!b->isEnabled(), "a button stood ready for a mail the filter hid");
			Q_EMIT b->clicked();
		}
		CHECK(!asked[0], "a mail the filter hid was marked or flagged");
		v.filter(QString());
		CHECK(list && list->currentRow() == 0 && acts[0]->isEnabled() && acts[1]->isEnabled(),
		      "a mail seen again was no longer the one chosen");
	}
	/* A FINDER'S KEYS, sec 1975: Down in the field goes into the list, to
	 * the first found, past rows the filter hid; Return opens that row and
	 * says no returnPressed. */
	{
		QLineEdit *find = fzn_test_finder(&v, QStringLiteral("Find a sender or a subject"));
		QListWidget *list = v.findChild<QListWidget *>();
		int returned = 0;

		if (find)
			QObject::connect(find, &QLineEdit::returnPressed, [&returned]() { returned++; });
		v.filter(QStringLiteral("grace"));
		if (list)
			list->setCurrentRow(-1);
		fzn_test_press(find, Qt::Key_Down);
		CHECK(find && list && list->currentRow() == 1 && v.focusWidget() == list,
		      "Down in the finder did not go to the first found");
		if (list)
			list->setCurrentRow(-1);
		opened.clear();
		fzn_test_press(find, Qt::Key_Return);
		CHECK(opened == QStringLiteral(ID_B) && !returned, "Return in the finder did not open the first found");
		v.filter(QString());
		v.hide();
	}
	CHECK(!v.open_row(9), "a row not there opened something");
	CHECK(v.findChild<QListWidget *>() && v.findChild<QListWidget *>()->wordWrap(),
	      "a long subject does not wrap (sec 1650)");
	v.set_threads(true);
	CHECK(!strcmp(asked, "list mail threads 0")
	              && v.rows()
	                         == QStringList({ "2024-12-04 12:00  Anna  Lunch", "   2024-12-05 12:00  Bo  Re: Lunch",
	                                          "2024-12-03 08:15  Grace Hopper  Old" })
	              && v.findChild<QListWidget *>()
	              && v.findChild<QListWidget *>()->item(1)->data(Qt::AccessibleTextRole).toString()
	                         == QStringLiteral("Unread: Reply, 1 down: 2024-12-05 12:00  Bo  Re: Lunch")
	              && v.findChild<QListWidget *>()->item(0)->data(Qt::AccessibleTextRole).isNull(),
	      "in conversations a reply was not indented under what it answers, and said to be one");
	v.set_threads(false);
	CHECK(!strcmp(asked, "list mail 0") && v.rows().size() == 3, "out of conversations the list was not as before");
	fzn_test_shot(&v, "mail_view");
	empty = 1;
	CHECK(v.refresh() && v.rows().isEmpty() && v.status() == QStringLiteral("No mail."), "no mail was not said");
	silent = 1;
	CHECK(!v.refresh() && v.status() == QStringLiteral("The node did not answer."), "a silent node was not said");
	test_a_page_at_a_time();
	if (failures) {
		fprintf(stderr, "mail_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("mail_view_test: all %d checks passed\n", checks);
	return 0;
}
