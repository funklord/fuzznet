/* gui traffic_view_test -- what this node has moved, sec 1182: a parent per
 * family and per host from the daemon's own sums, its rows beneath, a file
 * by the library's name and a peer by its address, what was open kept open
 * across a refresh, and a node that did not answer said so. */
#include "../phone_layout.h"
#include "../traffic_view.h"
#include "shot.h"

#include <QHeaderView>
#include <QApplication>
#include <QResizeEvent>
#include <QTreeWidget>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                       \
	do {                                                                                    \
		checks++;                                                                       \
		if (!(cond)) {                                                                  \
			failures++;                                                             \
			fprintf(stderr, "  FAIL traffic_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                               \
	} while (0)

#define ROOT "abababababababababababababababababababababababababababababababab"
#define HOST "aa00000000000000000000000000000000000000000000000000000000000001"
#define USER "bb00000000000000000000000000000000000000000000000000000000000002"

static int silent;

/* A NODE THAT SPEAKS TEXT, as a view's test node does: two families, three
 * rows over two hosts, and one file the library names. */
static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	unsigned from = 0;

	(void)ctx;
	if (silent)
		return 0;
	if (!strcmp(line, "get transfer"))
		return (size_t)snprintf(reply, cap, "ok files,4096,1048576 reconcile,10,20\n");
	if (sscanf(line, "list transfer %u", &from) == 1)
		return from ? (size_t)snprintf(reply, cap, "ok 3 %u\n", from)
		            : (size_t)snprintf(reply, cap,
		                               "ok 3 0 files,10.0.0.2:7000," ROOT ",100,200,3,4,1700000000,1700000060 "
		                               "files,10.0.0.3:7000,,5,6,0,0,5,5 "
		                               "reconcile,10.0.0.2:7000,,10,20,0,0,1,1\n");
	if (sscanf(line, "list catalog %u", &from) == 1)
		return from ? (size_t)snprintf(reply, cap, "ok 1 %u\n", from)
		            : (size_t)snprintf(reply, cap, "ok 1 0 " ROOT ",name,holiday,aa00000000000000\n");
	if (!strcmp(line, "get identity"))
		return (size_t)snprintf(reply, cap, "ok " HOST " " USER "\n");
	if (sscanf(line, "list file %u", &from) == 1)
		return (size_t)snprintf(reply, cap, "ok 0 %u\n", from);
	return (size_t)snprintf(reply, cap, "error no such thing\n");
}

static QTreeWidgetItem *top(QTreeWidget *t, const char *key)
{
	for (int i = 0; i < t->topLevelItemCount(); i++)
		if (t->topLevelItem(i)->text(0) == QString::fromLatin1(key))
			return t->topLevelItem(i);
	return nullptr;
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_traffic_view view(node, nullptr);
	QTreeWidgetItem *files, *reconcile, *near_host;

	/* NO WIDER THAN A 320 px SCREEN, sec 1503: a phone's cover screen. */
	CHECK(view.minimumSizeHint().width() <= 320, "the view is wider than a 320 px cover screen");

	{
		int before = failures;

		CHECK(0, "deliberate");
		CHECK(failures == before + 1, "a failure counts");
		failures = before;
		checks -= 1;
	}
	CHECK(view.summary() == QStringLiteral("nothing moving"), "a fresh view said something moved");
	CHECK(view.refresh(), "the node's traffic was not read");
	CHECK(view.summary().startsWith(QStringLiteral("3 row(s) across 2 host(s)")),
	      "the summary did not count the daemon's rows and hosts");
	files = top(view.by_family(), "files");
	reconcile = top(view.by_family(), "reconcile");
	CHECK(view.by_family()->topLevelItemCount() == 2 && files && reconcile,
	      "the families were not a parent each");
	CHECK(files && files->text(1) == QStringLiteral("2") && files->childCount() == 2
	              && files->text(2) == QStringLiteral("1.0 MB"),
	      "a family's parent was not the daemon's sum over its two rows");
	CHECK(files && files->childCount() == 2 && files->child(0)->text(0) == QStringLiteral("holiday")
	              && files->child(1)->text(0) == QStringLiteral("10.0.0.3:7000"),
	      "a file was not named from the library, or a chat row not by its peer");
	/* THE ROW CHOSEN KEPT ACROSS A POLL (sec 1515), as the place is. */
	view.by_family()->setCurrentItem(files->child(1));
	CHECK(view.refresh() && view.by_family()->currentItem()
	              && view.by_family()->currentItem()->text(0) == QStringLiteral("10.0.0.3:7000"),
	      "a refresh threw away the row chosen");
	files = top(view.by_family(), "files");
	reconcile = top(view.by_family(), "reconcile");
	near_host = top(view.by_host(), "10.0.0.2:7000");
	CHECK(view.by_host()->topLevelItemCount() == 2 && near_host && near_host->childCount() == 2
	              && near_host->child(0)->text(0) == QStringLiteral("files: holiday"),
	      "a host's parent did not hold its rows, each by its family");
	/* WHAT WAS OPEN STAYS OPEN, by key, across a refresh. */
	if (files)
		files->setExpanded(true);
	CHECK(view.refresh() && top(view.by_family(), "files") && top(view.by_family(), "files")->isExpanded()
	              && !top(view.by_family(), "reconcile")->isExpanded(),
	      "an open family was folded by a refresh, or a folded one opened");
	fzn_test_shot(&view, "traffic_view");
	silent = 1;
	CHECK(!view.refresh() && view.summary().startsWith(QStringLiteral("Traffic could not be read"))
	              && view.by_family()->topLevelItemCount() == 0 && view.by_host()->topLevelItemCount() == 0,
	      "a silent node was not said so, or its last rows still showed as moving");
	/* A PHONE'S WIDTH (sec 1564): the name and the rate; rows, down and
	 * up fold away, and come back at a desktop's. */
	view.show();
	view.resize(400, 600);
	app.processEvents();
	const bool folded = view.by_host()->isColumnHidden(1) && view.by_host()->isColumnHidden(3)
	                    && !view.by_host()->isColumnHidden(4) && view.by_family()->isColumnHidden(2);
	view.resize(900, 600);
	app.processEvents();
	CHECK(folded && !view.by_family()->isColumnHidden(2), "the traffic trees did not fold at a phone's width");
	CHECK(view.by_host()->header()->sectionResizeMode(0) == QHeaderView::ResizeToContents
	              && view.by_family()->header()->sectionResizeMode(0) == QHeaderView::ResizeToContents,
	      "a host's address or a family was cut to its column's default width");
	/* A PIN TAKEN WITH NO RESIZE (sec 1580): a host choosing the phone
	 * layout, then the desktop, in a window that keeps its size. */
	fzn_phone_layout_pin(1);
	app.processEvents();
	const bool pinned_folded = view.by_family()->isColumnHidden(2) && view.by_host()->isColumnHidden(1);
	fzn_phone_layout_pin(0);
	app.processEvents();
	CHECK(pinned_folded && !view.by_family()->isColumnHidden(2) && !view.by_host()->isColumnHidden(1),
	      "a layout pinned without a resize did not reach the view already drawn");
	/* A VIEW DELETED BY ANOTHER'S RESIZE, mid-pin (sec 1580): passed over,
	 * not handed to Qt dangling -- fuzzypickles' crash, 20261130T1913Z. */
	{
		auto *victim = new QWidget;
		struct killer : QWidget {
			QWidget *victim = nullptr;
			void resizeEvent(QResizeEvent *) override
			{
				delete victim;
				victim = nullptr;
			}
		} k;
		k.victim = victim;
		fzn_phone_layout_watch(&k);
		fzn_phone_layout_watch(victim);
		fzn_phone_layout_pin(1);
		CHECK(!k.victim, "fixture: the first view's resize did not delete the second");
		fzn_phone_layout_pin(0);
	}
	fzn_phone_layout_pin(-1);
	view.hide();
	if (failures) {
		fprintf(stderr, "gui traffic_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui traffic_view_test: all %d checks passed\n", checks);
	return 0;
}
