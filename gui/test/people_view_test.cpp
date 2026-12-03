/*
 * people_view_test -- the address book as a widget, sec 1646, against a
 * scripted node behind the ask callback: every entry by name with its
 * email and phone where it has them; a filter by a name, an address and
 * a number, case aside, and cleared; a row opened handing its note's id
 * to the host; an empty book said so; and a node that does not answer.
 */

#include "../people_view.h"

#include <QApplication>
#include <QListWidget>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                     \
	do {                                                                                  \
		checks++;                                                                     \
		if (!(cond)) {                                                                \
			failures++;                                                           \
			fprintf(stderr, "  FAIL people_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                             \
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
	if (empty && !strncmp(line, "list people ", 12u))
		return (size_t)snprintf(reply, cap, "ok 0 0\n");
	if (!strcmp(line, "list people 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 3 0 " ID_A ",anna@example.org,,Anna%%20Svensson " ID_B
		                        ",,+46%%208%%20555%%200199,Erik%%20Berg " ID_C ",,,Old\n");
	return (size_t)snprintf(reply, cap, "error unknown\n");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_people_view v(node, nullptr);
	QString opened;

	v.set_open([&opened](const QString &id) { opened = id; });
	CHECK(v.refresh() && !strcmp(asked, "list people 0"), "the address book was not asked");
	CHECK(v.rows()
	              == QStringList({ "Anna Svensson  anna@example.org", "Erik Berg  +46 8 555 0199", "Old" }),
	      "the entries were not each by name, with an email or a phone where it has one");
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
			Q_EMIT list->itemClicked(list->item(2));
			Q_EMIT list->itemActivated(list->item(2));
		}
		CHECK(list && opened == QStringLiteral(ID_C) && opens == 1, "a tap did not open the row, once");
		v.set_open([&opened](const QString &id) { opened = id; });
	}
	v.filter(QStringLiteral("ANNA"));
	CHECK(v.rows() == QStringList({ "Anna Svensson  anna@example.org" }), "a filter by name, case aside, kept others");
	v.filter(QStringLiteral("0199"));
	CHECK(v.rows() == QStringList({ "Erik Berg  +46 8 555 0199" }), "a filter by a number kept others");
	v.filter(QStringLiteral("example.org"));
	CHECK(v.rows().size() == 1, "a filter by an address kept others");
	CHECK(v.refresh() && v.rows().size() == 1, "a refresh dropped the filter");
	v.filter(QString());
	CHECK(v.rows().size() == 3, "a cleared filter did not show every entry again");
	CHECK(!v.open_row(9), "a row not there opened something");
	CHECK(v.findChild<QListWidget *>() && v.findChild<QListWidget *>()->wordWrap(), "a long name does not wrap (sec 1650)");
	empty = 1;
	CHECK(v.refresh() && v.rows().isEmpty() && v.status() == QStringLiteral("The address book is empty."),
	      "an empty book was not said");
	silent = 1;
	CHECK(!v.refresh() && v.status() == QStringLiteral("The node did not answer."), "a silent node was not said");
	if (failures) {
		fprintf(stderr, "people_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("people_view_test: all %d checks passed\n", checks);
	return 0;
}
