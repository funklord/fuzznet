/*
 * people_view_test -- the address book as a widget, sec 1646, against a
 * scripted node behind the ask callback: every entry by name with its
 * email and phone where it has them; a filter by a name, an address and
 * a number, case aside, and cleared; a row opened handing its note's id
 * to the host; an empty book said so; and a node that does not answer.
 */

#include "../people_view.h"
#include "find_keys.h"
#include "shot.h"

#include <QApplication>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>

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

#define ID_D "dd00000000000000000000000000000000000000000000000000000000000004"
#define ID_E "ee00000000000000000000000000000000000000000000000000000000000005"

static int silent, empty, dupes, refuse_merge, merges;
static char asked[160], merged[400];

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	snprintf(asked, sizeof(asked), "%s", line);
	if (silent)
		return 0;
	if (empty && !strncmp(line, "list people ", 12u))
		return (size_t)snprintf(reply, cap, "ok 0 0\n");
	/* MERGE DUPLICATES, sec 1687: two Erik Bergs and two Anna Svenssons,
	 * in other cases and spacing -- the capitals listed first, as byte
	 * order puts them -- until both are merged. */
	if (dupes && merges < 2 && !strcmp(line, "list people 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 5 0 " ID_E ",,1,ANNA%%20SVENSSON " ID_A ",anna@example.org,,Anna%%20Svensson " ID_B
		                        ",,+46%%208%%20555%%200199,Erik%%20Berg " ID_D ",,+46%%2070,erik%%20%%20berg " ID_C
		                        ",,,Old\n");
	if (!strncmp(line, "set note ", 9u) && strstr(line, " merge ")) {
		snprintf(merged + strlen(merged), sizeof(merged) - strlen(merged), "%s|", line + 9);
		if (refuse_merge == 1 || (refuse_merge == 2 && strstr(line, " merge " ID_E)))
			return (size_t)snprintf(reply, cap, "error not an address-book entry\n");
		merges++;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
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
	/* A FINDER'S KEYS, sec 1975: Down in the field goes into the list, to
	 * the first found, past rows the filter hid; Return opens that row and
	 * says no returnPressed. */
	{
		QLineEdit *find = fzn_test_finder(&v, QStringLiteral("Find a name, an address or a number"));
		QListWidget *list = v.findChild<QListWidget *>();
		int returned = 0;

		if (find)
			QObject::connect(find, &QLineEdit::returnPressed, [&returned]() { returned++; });
		v.filter(QStringLiteral("0199"));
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
	CHECK(v.findChild<QListWidget *>() && v.findChild<QListWidget *>()->wordWrap(), "a long name does not wrap (sec 1650)");
	/* MERGE DUPLICATES, sec 1687. */
	{
		QPushButton *merge = v.findChild<QPushButton *>(QStringLiteral("merge_duplicates"));

		CHECK(merge && !merge->isEnabled(), "Merge duplicates offered with none");
		dupes = 1;
		CHECK(v.refresh() && merge && merge->isEnabled() && merge->text() == QStringLiteral("Merge 2 duplicates"),
		      "two duplicates, in another case and spacing, not offered");
		refuse_merge = 1;
		merged[0] = '\0';
		CHECK(v.merge_duplicates() == -1 && v.status() == QStringLiteral("Not merged: not an address-book entry"),
		      "a refused merge was not said");
		/* ONE OF THEM REFUSED, sec 2420: the other is merged, and both said. It ended there,
		 * at every press. */
		refuse_merge = 2;
		merged[0] = '\0';
		CHECK(v.merge_duplicates() == 1 && !strcmp(merged, ID_A " merge " ID_E "|" ID_B " merge " ID_D "|")
		              && v.status() == QStringLiteral("1 merged: Erik Berg. 1 not merged, Anna Svensson the first of them: "
		                                              "not an address-book entry"),
		      qPrintable("one refused merge kept the rest from being made: " + v.status()));
		merges = 0;
		(void)v.refresh();
		refuse_merge = 0;
		merged[0] = '\0';
		if (merge)
			merge->click();
		CHECK(!strcmp(merged, ID_A " merge " ID_E "|" ID_B " merge " ID_D "|"),
		      "each duplicate was not merged into its name's first not in capitals, else its first");
		CHECK(v.rows().size() == 3 && merge && !merge->isEnabled()
		              && v.status() == QStringLiteral("Merged 2 duplicates: Anna Svensson, Erik Berg."),
		      "the merged book was not asked again, or the merge not said");
		dupes = 0;
	}
	fzn_test_shot(&v, "people_view");
	empty = 1;
	/* THE ANSWER KEPT across the host's refresh, sec 1733. */
	CHECK(v.refresh() && v.rows().isEmpty()
	              && v.status() == QStringLiteral("Merged 2 duplicates: Anna Svensson, Erik Berg."),
	      "a refresh dropped the answer to the last act");
	{
		fzn_people_view fresh(node, nullptr);

		CHECK(fresh.refresh() && fresh.rows().isEmpty()
		              && fresh.status() == QStringLiteral("The address book is empty."),
		      "an empty book was not said");
	}
	silent = 1;
	CHECK(!v.refresh() && v.status() == QStringLiteral("The node did not answer."), "a silent node was not said");
	if (failures) {
		fprintf(stderr, "people_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("people_view_test: all %d checks passed\n", checks);
	return 0;
}
