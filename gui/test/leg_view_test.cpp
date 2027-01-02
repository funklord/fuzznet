/*
 * leg_view_test -- this host's legs on a widget, sec 1210, against a
 * scripted node behind the ask callback: an answering leg and one never
 * answered, each figure where it belongs, the tooltip's sentences, an
 * over-budget leg said, a node from before sec 1210 read, the phone's
 * width, no legs, and a silent node.
 */

#include "../leg_view.h"
#include "shot.h"

#include <QApplication>
#include <QComboBox>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                  \
	do {                                                                               \
		checks++;                                                                  \
		if (!(cond)) {                                                             \
			failures++;                                                        \
			fprintf(stderr, "  FAIL leg_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                          \
	} while (0)

/* A LEG ANSWERING at 42 ms, 25 per mille lost, observed 3 s ago, asked 1.5 s
 * ago and answered 125 s ago, one ask out, in use, costing 43 ms, unlimited; A LEG never
 * answered, four lost in a row, no peer at it, its budget spent. */
static const char *legs = "ok 2 1 0 192.0.2.7:4000,42,25,1,3,10,9,9,9,1500,125000,0,1,1,43,0,1700,86400000 "
                          "198.51.100.2:4000,-,-,0,-,4,0,4,0,2000,-,4,0,0,-,1000000,1000000,86400000\n";
static int silent;
/* A LEG's BUDGET, sec 1728: as this host holds it, empty for the default. */
static char budget[32], budget_said[96];
/* A CONNECTION PAID BY AMOUNT, sec 2400: net/metered as set, empty for the default; whether the
 * node is one from before. */
static char paid[8];
static int before;

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (silent)
		return 0;
	if (!strcmp(line, "list leg 0"))
		return (size_t)snprintf(reply, cap, "%s", legs);
	if (!strcmp(line, "get metered") && !before)
		return (size_t)snprintf(reply, cap, "ok %s by=%s system=yes program=unknown chosen=%s wait limit=2097152 waiting=0,0 "
		                                    "there=0,0 asked=0\n", !strcmp(paid, "off") ? "free" : "metered",
		                        paid[0] ? "setting" : "system", !paid[0] ? "unknown" : !strcmp(paid, "on") ? "yes" : "no");
	if (!strcmp(line, "get schema net/metered"))
		return (size_t)snprintf(reply, cap, "ok net/metered,flag,host,0,0,-,-,lower,metered\n");
	if (!strncmp(line, "set setting host net/metered ", 29)) {
		snprintf(paid, sizeof paid, "%s", line + 29);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "remove setting host net/metered")) {
		paid[0] = '\0';
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "get schema net/budget"))
		return (size_t)snprintf(reply, cap, "ok net/budget,count,host,0,1125899906842624,-,-,bytes,budget\n");
	if (!strcmp(line, "get setting here net/budget"))
		return budget[0] ? (size_t)snprintf(reply, cap, "ok host 0 %s\n", budget)
		                 : (size_t)snprintf(reply, cap, "ok absent\n");
	if (!strncmp(line, "set setting host net/budget ", 28)) {
		snprintf(budget, sizeof budget, "%s", line + 28);
		snprintf(budget_said, sizeof budget_said, "%s", line);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "remove setting host net/budget")) {
		budget[0] = '\0';
		snprintf(budget_said, sizeof budget_said, "%s", line);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	return (size_t)snprintf(reply, cap, "error no such thing\n");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_leg_view v(node, nullptr);

	v.resize(800, 400);
	CHECK(v.refresh() && v.summary() == "2 legs, 1 answering", "the summary was not two legs, one answering");
	CHECK(v.rows().value(0) == "192.0.2.7:4000 | udp | 42 ms | 9 of 10 | 43 ms | unlimited",
	      "the answering leg's row was not its address, link, latency, answers, cost and budget");
	CHECK(v.rows().value(1) == "198.51.100.2:4000 | udp | unmeasured | 0 of 4, 4 lost in a row | - | 976.6 KB of 976.6 KB",
	      "the silent leg was not unmeasured, its losses in a row, no cost, its budget spent");
	CHECK(v.detail(0) == "last asked 1 s ago\nlast answered 2 min ago\nan ask is out and unanswered",
	      "the answering leg's tooltip was not its last ask, last answer and the ask out");
	CHECK(v.detail(1).contains("never answered") && v.detail(1).contains("no peer is reached")
	              && v.detail(1).contains("budget is spent"),
	      "the silent leg's tooltip did not say never answered, not in use, budget spent");

	/* A PHONE: the address and what came back, nothing else. */
	v.narrow(true);
	CHECK(v.rows().value(0) == "192.0.2.7:4000 | 9 of 10", "a narrow view kept more than address and answers");
	v.narrow(false);
	/* A PIXEL'S 411 DP IS A PHONE (sec 1560): sec 1271's line, not 400. */
	v.show();
	v.resize(500, 400);
	app.processEvents();
	CHECK(v.rows().value(0) == "192.0.2.7:4000 | 9 of 10", "a 500 px view was not laid out for a phone");
	v.resize(800, 400);
	app.processEvents();
	CHECK(v.rows().value(0).count(QStringLiteral(" | ")) > 1, "an 800 px view stayed laid out for a phone");
	v.hide();

	/* HOW MUCH A LEG MAY CARRY, sec 1728: a chooser under the table, the
	 * default (no limit) first and chosen; a budget set for this host and
	 * said with the legs' window; Default cleared, not written; a value set
	 * elsewhere shown as itself. */
	CHECK(v.budget_choices() == QStringList({ "Default (no limit)", "50 MB", "200 MB", "1 GB", "5 GB" })
	              && v.budget_chosen() == 0,
	      "the budgets offered, or the default chosen, were not as the host holds them");
	CHECK(v.choose_budget(2) && !strcmp(budget_said, "set setting host net/budget 209715200") && v.budget_chosen() == 2
	              && v.status() == "Files are fetched over each leg until it has carried 200 MB a day now.",
	      "200 MB was not set for this host, chosen and said with its window");
	/* THE BUDGET'S WORDS WHOLE in its box (fuzzypickles' a11y walk). */
	{
		fzn_leg_view fresh(node, nullptr);
		auto *budget = fresh.findChild<QComboBox *>("leg_budget");

		/* SHOWN BEFORE IT IS FILLED, as a host shows a page and then
		 * refreshes it. */
		fresh.resize(900, 600);
		fresh.show();
		QApplication::processEvents();
		(void)fresh.refresh();
		QApplication::processEvents();
		int words = 0;
		for (int i = 0; budget && i < budget->count(); i++)
			words = qMax(words, budget->fontMetrics().horizontalAdvance(budget->itemText(i)));
		CHECK(budget && budget->count() > 1 && budget->width() > words,
		      "the leg budget's box cut its words");
	}
	fzn_test_shot(&v, "leg_view");
	CHECK(v.choose_budget(0) && !strcmp(budget_said, "remove setting host net/budget") && !budget[0]
	              && v.budget_chosen() == 0 && v.status() == "Files are fetched over each leg without a limit now.",
	      "the default chosen again was written, not cleared");
	snprintf(budget, sizeof budget, "3145728");
	CHECK(v.refresh() && v.budget_choices().last() == "3 MB" && v.budget_chosen() == 5,
	      "3 MB set elsewhere was not shown as itself and chosen");
	budget[0] = '\0';

	/* PAID BY AMOUNT, sec 2400: as the system says unless a person chose, and the choice taken back
	 * is no value. */
	CHECK(v.metered_choices() == QStringList({ "Default (the system says yes)", "Always", "Never" }) && v.metered_chosen() == 0
	              && v.waits() == "Files over 2 MB that nobody asked for wait for Wi-Fi. Messages, and what you ask for, go on.",
	      "what the system says of the connection, or what it does, was not said");
	fzn_test_shots([]() {
		auto *w = new fzn_leg_view(node, nullptr);
		(void)w->refresh();
		return w;
	}, "leg_metered");
	CHECK(v.choose_metered(2) && !strcmp(paid, "off") && v.metered_chosen() == 2
	              && v.waits() == "Files of any size are copied between your devices over it.",
	      "a connection said never to be paid by amount was not set so");
	CHECK(v.choose_metered(1) && !strcmp(paid, "on") && v.metered_chosen() == 1, "nor one said always to be");
	CHECK(v.choose_metered(0) && !paid[0] && v.metered_chosen() == 0, "the default chosen again was written, not cleared");
	before = 1;
	CHECK(v.refresh() && v.waits().isEmpty() == false && !v.findChild<QComboBox *>("leg_metered")->isEnabled(),
	      "a node from before offered what it does not know");
	before = 0;

	/* A NODE FROM BEFORE SEC 1210: nine fields, read, the rest unsaid. */
	legs = "ok 1 0 0 192.0.2.7:4000,42,25,1,3,10,9,9,9\n";
	CHECK(v.refresh() && v.rows().value(0) == "192.0.2.7:4000 | udp | 42 ms | 9 of 10 | - | unlimited",
	      "an older node's leg was not read");
	legs = "ok 0 0 0\n";
	CHECK(v.refresh() && v.rows().isEmpty() && v.summary().startsWith("No legs yet"),
	      "no legs was not said so");
	legs = "ok 1 0 0 192.0.2.7:4000,42,25,1,3,10,9,9,9\n";
	CHECK(v.refresh() && v.rows().size() == 1, "fixture: a leg on screen before the node goes silent");
	silent = 1;
	CHECK(!v.refresh() && v.summary() == "The node did not answer." && v.rows().isEmpty(),
	      "a silent node was not said so, or its rows stayed");

	/* NO WIDER THAN A 320 px SCREEN, sec 1503: a phone's cover screen. */
	CHECK(v.minimumSizeHint().width() <= 320, "the view is wider than a 320 px cover screen");
	CHECK(0, "deliberate");
	failures--;
	if (failures) {
		fprintf(stderr, "gui leg_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui leg_view_test: all %d checks passed\n", checks);
	return 0;
}
