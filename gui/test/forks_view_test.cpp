/*
 * forks_view_test -- what a user's hosts decided apart, on a widget, sec
 * 1127, against a scripted node behind the ask callback: two subjects with
 * two sides each, grouped and dated; a side's value in caret form; the
 * chosen side kept with the value exactly as listed; nothing kept with no
 * side chosen; a refusal; and a node that does not answer.
 */

#include "../forks_view.h"
#include "shot.h"

#include <QApplication>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <QAbstractItemView>
#include <QTreeWidget>
#include <functional>

/* A ROW CHOSEN STAYS CHOSEN ACROSS A REFRESH (sec 1488): the list named
 * `name`, its row `row` chosen, `again` run as a host's poll would, and
 * the same row's text still the one chosen. */
static bool kept_row(QWidget *v, const QString &name, int row, const std::function<bool()> &again)
{
	for (QAbstractItemView *w : v->findChildren<QAbstractItemView *>())
		if (w->accessibleName() == name) {
			const QModelIndex at = w->model()->index(row, 0);
			const QString was = at.data().toString();
			w->setCurrentIndex(at);
			if (was.isEmpty() || !again())
				return false;
			return w->currentIndex().isValid() && w->currentIndex().data().toString() == was;
		}
	return false;
}

static int checks, failures;

#define CHECK(cond, what)                                                                    \
	do {                                                                                 \
		checks++;                                                                    \
		if (!(cond)) {                                                               \
			failures++;                                                          \
			fprintf(stderr, "  FAIL forks_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                            \
	} while (0)

#define PHONE "0a0a000000000000000000000000000000000000000000000000000000000001"
#define DESK "0b0b000000000000000000000000000000000000000000000000000000000002"

static int silent, refuse, named;
static char last[200];

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (silent)
		return 0;
	/* LOG LEVEL: debug on the phone, info on the desk. RELAY: on, and a
	 * value holding an escape. Times are milliseconds. */
	if (!strcmp(line, "list fork 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 0 4 0 log/level," PHONE ",1700000000000,-,debug "
		                        "log/level," DESK ",1700000060000,-,info relay/enabled," PHONE
		                        ",1700000120000,-,on relay/enabled," DESK ",1700000180000,-,"
		                        "o%%1bff\n");
	/* THE HOSTS NAMED (sec 1803): this device the phone, the desk a sibling. */
	if (named && !strcmp(line, "get identity"))
		return (size_t)snprintf(reply, cap, "ok " PHONE " " PHONE "\n");
	if (named && !strcmp(line, "list sibling 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 " DESK ",-,1,0,desk\n");
	/* A READ IS NO ACT: the names of the hosts asked at each refresh (sec
	 * 1803) are not what a keep is checked by. */
	if (!strncmp(line, "get ", 4) || !strncmp(line, "list ", 5))
		return (size_t)snprintf(reply, cap, "error no such thing\n");
	snprintf(last, sizeof last, "%s", line);
	if (refuse)
		return (size_t)snprintf(reply, cap, "denied only an admin may change that\n");
	return (size_t)snprintf(reply, cap, "ok\n");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	setenv("TZ", "UTC", 1);
	tzset();
	QApplication app(argc, argv);
	fzn_forks_view v(node, nullptr);

	CHECK(v.refresh()
	              && v.shown()
	                         == QStringList({ "log/level", "  debug -- 0a0a000000000000, 2023-11-14 22:13",
	                                          "  info -- 0b0b000000000000, 2023-11-14 22:14",
	                                          "relay/enabled", "  on -- 0a0a000000000000, 2023-11-14 22:15",
	                                          "  o^[ff -- 0b0b000000000000, 2023-11-14 22:16" }),
	      "the sides were not grouped by subject, dated, and shown in caret form");
	CHECK(kept_row(&v, "What was decided apart", 1, [&]() { return v.refresh(); }),
	      "a chosen subject was dropped by a refresh");
	/* ONE FOLDED STAYS FOLDED (sec 2176): each poll opened it again. */
	{
		auto *tree = v.findChild<QTreeWidget *>();

		if (tree)
			tree->topLevelItem(0)->setExpanded(false);
		CHECK(tree && v.refresh() && !tree->topLevelItem(0)->isExpanded() && tree->topLevelItem(1)->isExpanded(),
		      "a refresh opened the subject somebody had folded, or folded another");
		if (tree)
			tree->topLevelItem(0)->setExpanded(true);
	}

	last[0] = '\0';
	CHECK(!v.keep() && !last[0], "a side was kept with none chosen");
	v.select(0, -1);
	CHECK(!v.keep() && !last[0], "a subject's own row was kept as though it were a side");
	v.select(0, 1);
	CHECK(v.keep() && !strcmp(last, "set setting estate log/level info")
	              && v.status() == "Kept for log/level; every host takes it.",
	      "the desk's side was not kept as its value");
	/* THE ANSWER KEPT across the host's refresh, sec 1733. */
	CHECK(v.refresh() && v.status() == "Kept for log/level; every host takes it.",
	      "a refresh dropped the answer to the keep");
	v.select(1, 1);
	CHECK(v.keep() && !strcmp(last, "set setting estate relay/enabled o%1bff"),
	      "a side holding an escape was not kept with exactly its bytes");

	named = 1;
	CHECK(v.refresh() && v.shown().value(1) == "  debug -- this device (0a0a0000), 2023-11-14 22:13"
	              && v.shown().value(2) == "  info -- desk (0b0b0000), 2023-11-14 22:14",
	      "a side's host was not named as the person knows it");
	named = 0;
	(void)v.refresh();

	refuse = 1;
	v.select(0, 0);
	CHECK(!v.keep() && v.status() == "only an admin may change that", "a refusal lost the node's words");
	refuse = 0;

	silent = 1;
	CHECK(!v.refresh() && v.status() == "The node did not answer.", "a silent node was not said so");

	/* NO WIDER THAN A 320 px SCREEN, sec 1503: a phone's cover screen. */
	CHECK(v.minimumSizeHint().width() <= 320, "the view is wider than a 320 px cover screen");
	CHECK(0, "deliberate");
	failures--;
	fzn_test_shot(&v, "forks_view");
	if (failures) {
		fprintf(stderr, "gui forks_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui forks_view_test: all %d checks passed\n", checks);
	return 0;
}
