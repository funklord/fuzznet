/*
 * settings_view_test -- the node's settings on a widget, sec 1103, against a
 * scripted node behind the ask callback: the schema listed, a flag offering
 * the default beside on and off, where a value stands, the schema's notes, a
 * value set, the default chosen again as a clear, a sensitive value never
 * shown, and a refusal in the node's words.
 */

#include "../settings_view.h"
#include "font_scale.h"
#include "shot.h"
#include <qtkit/qtkit_sheet.h>

#include <QAccessible>
#include <QApplication>
#include <QElapsedTimer>
#include <QTreeWidget>

#include <stdio.h>
#include <string.h>
#include <QAbstractItemView>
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

#define CHECK(cond, what)                                                                       \
	do {                                                                                    \
		checks++;                                                                       \
		if (!(cond)) {                                                                  \
			failures++;                                                             \
			fprintf(stderr, "  FAIL settings_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                               \
	} while (0)

#define GPS "net/gps,flag,host,0,1,off,-,-,sample%20gpsd"
#define RING "call/ring,duration,estate,5,600,45s,s,restart+advertised,how%20long%20a%20call%20rings"
#define TOKEN "net/token,text,host,0,64,-,-,sensitive,a%20token"
/* A WITHHELD FLAG (sec 1572), as remote/admin is: its value never sent. */
#define LOCK "zone/lock,flag,host,0,1,off,-,sensitive,a%20lock"
#define DEEP "net/deep,count,host,0,9,3,-,advanced,a%20knob"
#define B_HOST "bb00000000000000000000000000000000000000000000000000000000000002"
#define C_HOST "cc00000000000000000000000000000000000000000000000000000000000003"

/* THE NODE: each setting's value, or none, and what it says to a write. */
static char gps[32], ring[32], token[32], lock[32];
static const char *write_reply = "ok";
static char last[128];
/* ONE SETTING'S VALUE UNREAD, and another machine whose schema is unread
 * (sec 2024). */
static const char *unread_key = "";
static bool schema_unread;

static char *cell(const char *key)
{
	return !strcmp(key, "net/gps") ? gps : !strcmp(key, "call/ring") ? ring : !strcmp(key, "zone/lock") ? lock : token;
}

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	char key[32];

	(void)ctx;
	if (!strcmp(line, "list schema 0") && schema_unread)
		return (size_t)snprintf(reply, cap, "error that machine is not reached\n");
	if (unread_key[0] && !strncmp(line, "get setting ", 12) && strstr(line, unread_key))
		return (size_t)snprintf(reply, cap, "error the setting is not to be read now\n");
	if (!strcmp(line, "list schema 0"))
		return (size_t)snprintf(reply, cap, "ok 5 0 %s %s %s %s %s\n", GPS, RING, TOKEN, DEEP, LOCK);
	if (!strcmp(line, "list setting-holders call/ring 0"))
		return (size_t)snprintf(reply, cap, "ok 4 0 2 0 %s,4,1700 %s,2,1600\n", B_HOST, C_HOST);
	if (sscanf(line, "get schema %31s", key) == 1)
		return (size_t)snprintf(reply, cap, "ok %s\n",
		                        !strcmp(key, "net/gps")     ? GPS
		                        : !strcmp(key, "call/ring") ? RING
		                        : !strcmp(key, "zone/lock") ? LOCK
		                                                    : TOKEN);
	if (sscanf(line, "get setting here %31s", key) == 1 || sscanf(line, "get setting estate %31s", key) == 1) {
		const char *v = cell(key);
		if (!*v)
			return (size_t)snprintf(reply, cap, "ok absent\n");
		return !strncmp(line, "get setting here", 16)
		               ? (size_t)snprintf(reply, cap, "ok host 2 %s\n", v)
		               : (size_t)snprintf(reply, cap, "ok 2 %s\n", v);
	}
	snprintf(last, sizeof last, "%s", line);
	char scope[16], value[32] = "";
	if (sscanf(line, "set setting %15s %31s %31s", scope, key, value) == 3 && !strcmp(write_reply, "ok"))
		snprintf(cell(key), 32, "%s", value);
	if (sscanf(line, "remove setting %15s %31s", scope, key) == 2 && !strcmp(write_reply, "ok"))
		cell(key)[0] = '\0';
	return (size_t)snprintf(reply, cap, "%s\n", write_reply);
}

static bool not_gps(void *ctx, const char *key)
{
	(void)ctx;
	return strcmp(key, "net.gps") != 0;
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_settings_view v(node, nullptr);

	CHECK(v.refresh() && v.keys() == QStringList({ "net.gps", "net.token", "call.ring", "zone.lock" }),
	      "the settings were not listed");
	/* A SETTING CHOSEN, under its heading, kept by a refresh (sec 1488). */
	{
		QAbstractItemView *list = nullptr;
		for (QAbstractItemView *w : v.findChildren<QAbstractItemView *>())
			if (w->accessibleName() == "Settings")
				list = w;
		CHECK(list && v.select(1), "fixture: a setting chosen");
		const QString was = list ? list->currentIndex().data().toString() : QString();
		CHECK(!was.isEmpty() && v.refresh() && list->currentIndex().data().toString() == was,
		      "a chosen setting was dropped by a refresh");
		/* A GROUP FOLDED STAYS FOLDED, the setting chosen in it chosen
		 * still (sec 2176). */
		auto *tree = qobject_cast<QTreeWidget *>(list);
		if (tree)
			tree->topLevelItem(0)->setExpanded(false);
		CHECK(tree && v.refresh() && !tree->topLevelItem(0)->isExpanded() && tree->topLevelItem(1)->isExpanded()
		              && tree->currentIndex().data().toString() == was,
		      "a refresh opened the group somebody had folded, or dropped the setting chosen in it");
		if (tree)
			tree->topLevelItem(0)->setExpanded(true);
	}

	/* THE CHOICE AND A VALUE TYPED KEPT ACROSS A REFRESH (sec 1570),
	 * fuzzypickles' two: a host refreshes a shown page every two seconds. */
	{
		const int last = v.keys().size() - 1;
		const QString key = v.keys().value(last);
		CHECK(v.select(last) && v.refresh() && v.chosen_setting() == key && v.can_reach(),
		      "the last setting chosen was not chosen again after a refresh, Reach with it");
		CHECK(v.select(2), "fixture: a duration chosen");
		v.choose("7m");
		CHECK(v.refresh() && v.chosen_setting() == v.keys().value(2) && v.chosen() == "7m",
		      "a value typed and not applied was lost to a refresh");
		CHECK(v.select(2) && v.chosen() != "7m", "choosing a setting again did not read it afresh");
	}
	/* ANOTHER SETTING CHOSEN AND ITS READ FAILING, sec 2024: the last one's
	 * value and Apply stayed, and Apply wrote the last one's value to it. */
	{
		CHECK(v.select(0), "fixture: the flag chosen");
		v.choose("on");
		unread_key = "call/ring";
		last[0] = '\0';
		CHECK(!v.select(2) && v.status() == "the setting is not to be read now", "a failed read was not said");
		CHECK(v.chosen().isEmpty() && v.offered().isEmpty() && !v.apply() && !last[0],
		      "a setting whose read failed kept the last one's value, or Apply wrote it there");
		unread_key = "";
		CHECK(v.select(2) && !v.chosen().isEmpty(), "read again, the setting was not shown");
	}
	/* ANOTHER MACHINE CHOSEN, sec 2024: a value half typed on the last was
	 * carried over onto the same key there; and its schema unread, the
	 * last one's settings stayed listed and Apply wrote to the new one. */
	{
		CHECK(v.select(2), "fixture: a duration chosen");
		v.choose("9m");
		/* THE HOST'S ANSWER TO fzn_connect_view's on_changed. */
		v.forget();
		CHECK(v.keys().isEmpty() && v.refresh() && v.chosen_setting().isEmpty() && v.chosen() != "9m"
		              && v.keys().size() == 4,
		      "a value typed for the last machine was carried over to another");
		/* A HOST THAT ONLY REFRESHES, as before: a failed read of the schema
		 * leaves nothing of the machine before it to act on. */
		CHECK(v.select(2), "fixture: a duration chosen again");
		v.choose("9m");
		schema_unread = true;
		last[0] = '\0';
		(void)v.refresh();
		CHECK(v.keys().isEmpty() && v.chosen_setting().isEmpty() && !v.apply() && !last[0]
		              && v.status() == "that machine is not reached",
		      "a schema unread kept the last one's settings, or Apply wrote one");
		schema_unread = false;
		CHECK(v.refresh() && v.keys().size() == 4 && v.chosen() != "9m", "read again, the settings were not listed afresh");
	}
	/* A FLAG: the default first, saying what it is, then on and off. */
	CHECK(v.select(0) && v.offered() == QStringList({ "Default (off)", "on", "off" })
	              && v.chosen() == "Default (off)" && v.where() == "Following the default.",
	      "an unset flag did not offer the default first and follow it");
	v.choose("on");
	QStringList logged;
	v.on_log([&logged](const QString &line) { logged << line; });
	CHECK(v.apply() && !strcmp(last, "set setting host net/gps on") && v.chosen() == "on"
	              && v.where() == "Set on this host." && logged == QStringList({ "net.gps: set." }),
	      "a flag set on was not written for the host, or did not read back");

	/* THE DEFAULT CHOSEN AGAIN IS A CLEAR, not `off` written down. */
	v.choose("Default (off)");
	CHECK(v.apply() && !strcmp(last, "remove setting host net/gps")
	              && v.where() == "Following the default.",
	      "choosing the default wrote a value instead of clearing it");

	/* A DURATION: typed, the node's to judge, its notes said. */
	CHECK(v.select(2) && v.notes().contains("5 s to 600 s") && v.notes().contains("restart")
	              && v.notes().contains("Peers can see"),
	      "a duration's bounds, restart or advertised note was not shown");
	v.choose("2m");
	/* ITS RESTART SAID (sec 1565), from the schema's flag. */
	CHECK(v.apply() && !strcmp(last, "set setting estate call/ring 2m")
	              && v.where().startsWith("Set above this host")
	              && v.status() == "call.ring: set; it takes effect when the node restarts.",
	      "an estate's duration was not written for the estate");
	/* THE ANSWER KEPT across the host's refresh, sec 1733. */
	CHECK(v.refresh() && v.status() == "call.ring: set; it takes effect when the node restarts.",
	      "a refresh dropped the answer to the setting");

	/* A HELD WRITE READ AGAIN once it lands (sec 1565): the node answers
	 * `held`, writes it about a second later, and the view reads it then. */
	{
		write_reply = "ok held";
		v.choose("3m");
		const bool taken = v.apply() && v.status() == "call.ring: taken; it is written within about a second.";
		write_reply = "ok";
		snprintf(cell("call/ring"), 32, "3m");
		QElapsedTimer waited;
		waited.start();
		while (waited.elapsed() < 1700)
			QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
		CHECK(taken && v.chosen() == "3m", "a held write was not read again once it landed");
		/* AND NOT OVER ANOTHER VALUE begun meanwhile, sec 2199. */
		write_reply = "ok held";
		v.choose("4m");
		(void)v.apply();
		write_reply = "ok";
		v.choose("5m");
		waited.restart();
		while (waited.elapsed() < 1700)
			QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
		CHECK(v.chosen() == "5m", "a value begun was taken away as the one before landed");
		(void)v.refresh();
	}
	/* A WITHHELD FLAG THAT IS SET (sec 1572), as remote/admin is: nothing
	 * chosen, since "off" would be a guess, and Apply refuses rather than
	 * writing one -- the fault fuzzypickles' page had (their 74281e61). */
	{
		snprintf(lock, sizeof lock, "on");
		const int at = (int)v.keys().indexOf(QStringLiteral("zone.lock"));
		last[0] = '\0';
		CHECK(at >= 0 && v.select(at) && v.chosen().isEmpty() && !v.apply() && !last[0]
		              && v.status().contains("Type a value"),
		      "a withheld flag that is set opened on a value, or was written by Apply untouched");
	}
	/* A SENSITIVE VALUE: set, never shown. */
	snprintf(token, sizeof token, "s3cret");
	CHECK(v.select(1) && v.chosen().isEmpty() && v.notes().contains("it is not shown"),
	      "a sensitive value was shown, or not said to be set");

	/* A SCREEN READER CHOOSES A SETTING, sec 1423: TalkBack's double tap is
	 * the row's accessible toggle, which only selects -- before, the row was
	 * not made current and nothing was chosen. Each row toggled as Android
	 * toggles it; the duration's must come up chosen, its notes said. */
	{
		/* A SCREEN READER COMING, sec 2045: only while one runs does qtkit
		 * choose a tree's rows through their cells, as TalkBack needs. */
		QAccessible::setActive(true);
		QCoreApplication::processEvents();
		QTreeWidget *tree = v.findChild<QTreeWidget *>();
		QAccessibleInterface *view = tree ? QAccessible::queryAccessibleInterface(tree) : nullptr;
		QAccessibleTableInterface *table = view ? view->tableInterface() : nullptr;
		bool chose = false;

		v.select(0);
		for (int r = 0; table && !chose && r < table->rowCount(); r++) {
			QAccessibleInterface *cell = table->cellAt(r, 0);
			QAccessibleActionInterface *act = cell ? cell->actionInterface() : nullptr;

			if (!act || !act->actionNames().contains(QAccessibleActionInterface::toggleAction()))
				continue;
			act->doAction(QAccessibleActionInterface::toggleAction());
			QCoreApplication::processEvents();
			chose = v.notes().contains("5 s to 600 s");
		}
		CHECK(table && chose, "a setting's row toggled as a screen reader toggles it was not chosen");
	}

	/* AN `act` THAT MOVES THE CURRENT ROW ITSELF, on a tree whose cells
	 * widen to rows, acts once, sec 1425 -- it narrowed the row, the
	 * widening reselected it, and the helper took that for another tap
	 * without end (fuzzypickles' settings tree). */
	{
		QTreeWidget tree;
		int acted = 0, r;

		tree.setColumnCount(2);
		for (r = 0; r < 3; r++) {
			QTreeWidgetItem *group = new QTreeWidgetItem(&tree, QStringList({ "group", "" }));

			new QTreeWidgetItem(group, QStringList({ "leaf", "value" }));
		}
		tree.expandAll();
		qtkit_choose_by_screen_reader(&tree, [&tree, &acted](const QModelIndex &at) {
			acted++;
			tree.setCurrentIndex(at);
		});
		/* The reader told of again, as qtkit hears of one coming. */
		QAccessible::setActive(true);
		QCoreApplication::processEvents();
		QAccessibleInterface *view = QAccessible::queryAccessibleInterface(&tree);
		QAccessibleTableInterface *table = view ? view->tableInterface() : nullptr;
		QAccessibleInterface *cell = table ? table->cellAt(1, 0) : nullptr;
		QAccessibleActionInterface *act = cell ? cell->actionInterface() : nullptr;

		if (act)
			act->doAction(QAccessibleActionInterface::toggleAction());
		for (r = 0; r < 20; r++)
			QCoreApplication::processEvents();
		CHECK(act && acted == 1, "an act moving the current row was run again and again");
	}

	/* WHERE A SHARED SETTING HAS REACHED; a host's own is said to be so. */
	v.select(2);
	CHECK(v.reach() && v.reached().contains("version 4") && v.reached().contains("bb00000000000000 has it")
	              && v.reached().contains("cc00000000000000 is behind, at 2"),
	      "where a shared setting has reached was not said host by host");
	v.select(0);
	CHECK(v.reach() && v.reached().contains("this host's own"),
	      "a host's own setting was not said to stay on the host");

	/* ADVANCED SETTINGS WAIT UNTIL ASKED FOR. */
	CHECK(!v.keys().contains("net.deep"), "an advanced setting was listed before it was asked for");
	v.show_advanced(true);
	CHECK(v.keys().contains("net.deep") && v.keys().size() == 5, "show advanced did not list it");
	v.show_advanced(false);
	CHECK(!v.keys().contains("net.deep"), "hiding advanced settings again did not");

	/* GROUPED BY THE FIRST PART, each group where its first key falls. */
	CHECK(v.groups() == QStringList({ "net", "call", "zone" }), "the settings were not grouped by first part");

	/* THE HOST'S FILTER: a key it handles itself is not offered. */
	v.set_filter(not_gps, nullptr);
	CHECK(!v.keys().contains("net.gps") && v.keys().contains("net.token"),
	      "a key the host filters out was still offered");
	v.set_filter(nullptr, nullptr);
	CHECK(v.keys().contains("net.gps"), "taking the filter away did not list the key again");

	/* A REFUSAL IN THE NODE'S WORDS. */
	write_reply = "malformed not a duration: forever";
	v.select(2);
	v.choose("forever");
	CHECK(!v.apply() && v.status() == "not a duration: forever",
	      "a refusal was not said in the node's words");

	/* NO WIDER THAN A 320 px SCREEN, sec 1503: a phone's cover screen. */
	CHECK(v.minimumSizeHint().width() <= 320, "the view is wider than a 320 px cover screen");
	/* AND A VALUE TO WRITE IN at a finger's size, as a phone has it: its arrow is
	 * 48 px wide (sec 2187). */
	{
		const fzn_test_touch touch;
		fzn_settings_view finger(node, nullptr);
		finger.refresh();
		finger.select(2);
		CHECK(finger.minimumSizeHint().width() <= 320, "at a finger's size the view is wider than a 320 px screen");
	}
	CHECK(0, "deliberate");
	failures--;
	fzn_test_shot(&v, "settings_view");
	CHECK(fzn_test_past_phone(&v).isEmpty(), qPrintable("the settings is wider than a phone with large letters: " + fzn_test_past_phone(&v)));
	if (failures) {
		fprintf(stderr, "gui settings_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui settings_view_test: all %d checks passed\n", checks);
	return 0;
}
