/*
 * mail_view_test -- the mail as a widget, sec 1653, against a scripted
 * node behind the ask callback: every mail newest first, its date in local
 * time, its sender and its subject, a missing one said so; a filter by a
 * sender and a subject, case aside, and cleared; a row opened handing its
 * note's id to the host; no mail said so; and a node that does not answer.
 */

#include "../mail_view.h"

#include <QApplication>
#include <QListWidget>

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

static int silent, empty;
static char asked[160];

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	snprintf(asked, sizeof(asked), "%s", line);
	if (silent)
		return 0;
	if (empty && !strncmp(line, "list mail ", 10u))
		return (size_t)snprintf(reply, cap, "ok 0 0\n");
	/* IN CONVERSATIONS, sec 1662: Bo's answer under Anna's lunch. */
	if (!strcmp(line, "list mail threads 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 3 0 " ID_A ",1733313600,0,Anna,Lunch " ID_B ",1733400000,1,Bo,Re%%3a%%20Lunch " ID_C
		                        ",1733213700,0,Grace%%20Hopper,Old\n");
	if (!strcmp(line, "list mail 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 3 0 " ID_A ",1733313600,Anna,Lunch " ID_B
		                        ",1733213700,Grace%%20Hopper,R%%c3%%a4kning " ID_C ",0,,\n");
	return (size_t)snprintf(reply, cap, "error unknown\n");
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
	                               QString::fromUtf8("2024-12-03 08:15  Grace Hopper  R\xc3\xa4kning"),
	                               "(no date)  (no sender)  (no subject)" }),
	      "the mail was not each its date, its sender and its subject, in the order given");
	CHECK(v.open_row(1) && opened == QStringLiteral(ID_B), "opening a row did not hand its note to the host");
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
	                         == QStringLiteral("Reply, 1 down: 2024-12-05 12:00  Bo  Re: Lunch")
	              && v.findChild<QListWidget *>()->item(0)->data(Qt::AccessibleTextRole).isNull(),
	      "in conversations a reply was not indented under what it answers, and said to be one");
	v.set_threads(false);
	CHECK(!strcmp(asked, "list mail 0") && v.rows().size() == 3, "out of conversations the list was not as before");
	empty = 1;
	CHECK(v.refresh() && v.rows().isEmpty() && v.status() == QStringLiteral("No mail."), "no mail was not said");
	silent = 1;
	CHECK(!v.refresh() && v.status() == QStringLiteral("The node did not answer."), "a silent node was not said");
	if (failures) {
		fprintf(stderr, "mail_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("mail_view_test: all %d checks passed\n", checks);
	return 0;
}
