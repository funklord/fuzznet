/*
 * alarms_view_test -- what is wrong on the estate's machines, sec 1817,
 * against a scripted node: rows named by the machine as the person knows it,
 * how bad in a word, unseen first; Mark seen asks the node with the raiser's
 * key and nothing clears an alarm; no alarm and no answer said apart; a
 * refresh with nothing new asks the list alone and leaves the rows (sec 2007).
 */

#include "../alarms_view.h"
#include "shot.h"
#include "sole_node.h"

#include <QApplication>
#include <QPushButton>
#include <QTableWidget>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                      \
	do {                                                                                   \
		checks++;                                                                      \
		if (!(cond)) {                                                                 \
			failures++;                                                            \
			fprintf(stderr, "  FAIL alarms_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                              \
	} while (0)

#define LAPTOP "0123456789abcdef"
#define BACKUP "fedcba9876543210"

static int silent, none, wake_seen, asked;
/* THE RAID UNSEEN AGAIN, or the clock's alarm gone (sec 2025). */
static int raid_unseen, clock_gone, wake_gone;
static char last_seen[128];

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	asked++;
	if (silent)
		return 0;
	if (!strcmp(line, "list alarm 0")) {
		if (none)
			return (size_t)snprintf(reply, cap, "ok 0 0 0\n");
		if (clock_gone)
			return (size_t)snprintf(reply, cap,
			                        "ok 0 2 0 " BACKUP ",raidcfgd.array,critical,1700000200,1,RAID%%206%%20degraded "
			                        LAPTOP ",fzn.hostup.wake." BACKUP ",error,1700000100,%d,host%%20" BACKUP "%%20is%%20needed\n",
			                        wake_seen);
		if (wake_gone)
			return (size_t)snprintf(reply, cap,
			                        "ok 0 2 0 " LAPTOP ",fzn.clock,warning,1700000000,0,this%%20machine's%%20clock%%20is%%2090%%20s%%20ahead "
			                        BACKUP ",raidcfgd.array,critical,1700000200,1,RAID%%206%%20degraded\n");
		if (raid_unseen)
			return (size_t)snprintf(reply, cap,
			                        "ok 0 3 0 " LAPTOP ",fzn.clock,warning,1700000000,0,this%%20machine's%%20clock%%20is%%2090%%20s%%20ahead "
			                        BACKUP ",raidcfgd.array,critical,1700000200,0,RAID%%206%%20degraded "
			                        LAPTOP ",fzn.hostup.wake." BACKUP ",error,1700000100,%d,host%%20" BACKUP "%%20is%%20needed\n",
			                        wake_seen);
		return (size_t)snprintf(reply, cap,
		                        "ok 0 3 0 " LAPTOP ",fzn.clock,warning,1700000000,0,this%%20machine's%%20clock%%20is%%2090%%20s%%20ahead "
		                        BACKUP ",raidcfgd.array,critical,1700000200,1,RAID%%206%%20degraded "
		                        LAPTOP ",fzn.hostup.wake." BACKUP ",error,1700000100,%d,host%%20" BACKUP "%%20is%%20needed\n",
		                        wake_seen);
	}
	if (!strcmp(line, "list sibling 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 2 0 " LAPTOP "000000000000000000000000000000000000000000000000,-,1,0,laptop "
		                        BACKUP "000000000000000000000000000000000000000000000000,-,1,0,backup03\n");
	if (!strncmp(line, "set alarm ", 10)) {
		snprintf(last_seen, sizeof last_seen, "%s", line + 10);
		if (!strcmp(line + 10, LAPTOP " fzn.hostup.wake." BACKUP " seen"))
			wake_seen = 1;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	return (size_t)snprintf(reply, cap, "unsupported\n");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_alarms_view v(node, nullptr);
	auto *table = v.findChild<QTableWidget *>();
	QPushButton *seen = nullptr;
	for (QPushButton *b : v.findChildren<QPushButton *>())
		if (b->text() == QStringLiteral("Mark seen"))
			seen = b;

	CHECK(v.refresh(), "the alarms were not read");
	CHECK(v.rows() == QStringList({ "backup03: Error: host " BACKUP " is needed",
	                                "laptop: Warning: this machine's clock is 90 s ahead",
	                                "backup03: Critical: RAID 6 degraded (seen)" }),
	      "not named, worded, and unseen first, worst first");
	CHECK(v.unseen() == 2 && v.status().contains("2 alarms not yet seen") && v.status().contains("goes by itself"),
	      "the status line did not count the unseen, or said a person clears them");
	CHECK(table && table->item(0, 1)->font().bold() && !table->item(2, 1)->font().bold(),
	      "an unseen alarm was not bold, or a seen one was");
	v.select(2);
	CHECK(seen && !seen->isEnabled(), "a seen alarm could be marked seen again");
	v.select(0);
	CHECK(seen && seen->isEnabled() && v.mark_seen(), "an unseen alarm could not be marked seen");
	CHECK(!strcmp(last_seen, LAPTOP " fzn.hostup.wake." BACKUP " seen"),
	      "seen was asked by the machine's name, not the raiser's key");
	CHECK(v.unseen() == 1 && v.status().contains("still goes only when"),
	      "marked seen, but not shown so, or said to have cleared it");
	for (QPushButton *b : v.findChildren<QPushButton *>())
		CHECK(!b->text().contains("Clear") && !b->text().contains("Dismiss") && !b->text().contains("Remove"),
		      "a button offers to clear an alarm by hand");

	/* THE NOTICE LINE'S WORDS: after one was seen, one unseen said whole. */
	CHECK(fzn_alarms_notice(node, nullptr) == QStringLiteral("laptop: Warning: this machine's clock is 90 s ahead"),
	      "one unseen alarm was not said whole for the notice line");
	wake_seen = 0;
	CHECK(fzn_alarms_notice(node, nullptr).startsWith("2 alarms not yet seen; the worst on backup03: Error: host"),
	      "two unseen alarms were not counted, the worst first");
	none = 1;
	CHECK(fzn_alarms_notice(node, nullptr).isEmpty(), "nothing unseen still made a notice");
	/* NONE, AND NOT READ, told apart: sec 2162. */
	{
		QString text = "as it was";

		CHECK(fzn_alarms_notice_read(node, nullptr, &text) && text.isEmpty(), "no alarm was read as no answer");
		none = 0;
		CHECK(fzn_alarms_notice_read(node, nullptr, &text) && text.startsWith("2 alarms not yet seen"), "alarms were not read");
		silent = 1;
		CHECK(!fzn_alarms_notice_read(node, nullptr, &text) && text.isEmpty(), "a node that did not answer was read as none");
		silent = 0;
		none = 1;
	}
	CHECK(v.refresh() && v.rows().isEmpty() && v.status() == QStringLiteral("Nothing is wrong."),
	      "no alarm did not say nothing is wrong");
	silent = 1;
	CHECK(!v.refresh() && v.status() != QStringLiteral("Nothing is wrong."),
	      "a node that does not answer read as nothing wrong");
	silent = none = 0;
	v.refresh();

	/* A REFRESH WITH NOTHING NEW, sec 2007: the list asked, and no name
	 * asked again nor a row made again -- every refresh asked the machines'
	 * names and rebuilt the table, which with 200 held the window. */
	{
		fzn_alarms_view w(node, nullptr);
		auto *t = w.findChild<QTableWidget *>();
		CHECK(w.refresh() && t && t->rowCount() == 3, "a fresh view did not show the three");
		QTableWidgetItem *first = t ? t->item(0, 1) : nullptr;
		const int before = asked;
		CHECK(w.refresh() && asked - before == 1, "a refresh with nothing new asked more than the list");
		CHECK(t && t->item(0, 1) == first, "a refresh with nothing new made the rows again");
		CHECK(w.rows() == v.rows(), "the rows kept were not the rows");
		wake_seen = 1;
		CHECK(w.refresh() && w.rows().size() == 3 && w.unseen() == 1 && t->item(0, 1) != first,
		      "an alarm seen elsewhere was not shown at the next refresh");
		wake_seen = 0;
	}
	/* WHAT WOULD GO WITH THE MACHINE, sec 2215: said of one that is critical, as it is chosen, and
	 * of no other; it stands through a refresh, and goes with the choice. */
	{
		fzn_alarms_view w(node, nullptr);

		w.answer_binary(sole_binary, nullptr);
		sole_files = 3;
		sole_host = BACKUP;
		CHECK(w.refresh() && w.rows().value(2).contains("RAID") && !w.status().contains("alone has"),
		      "what a machine alone has was said before one was chosen");
		w.select(2);
		CHECK(w.status().contains("backup03 alone has 3 files of your library"),
		      "a machine's RAID fails, and nothing said what only it has");
		raid_unseen = 1;
		CHECK(w.refresh() && w.status().contains("not yet seen") && w.status().contains("backup03 alone has 3 files"),
		      "a refresh took what the chosen machine alone has off the screen");
		raid_unseen = 0;
		sole_host = LAPTOP;
		CHECK(w.refresh() && w.rows().value(1).contains("clock"), "fixture: the clock second");
		w.select(1);
		CHECK(!w.status().contains("alone has"), "a clock that is off was said to put files at risk");
		w.select(2);
		CHECK(!w.status().contains("alone has"), "another machine's files were said to go with this one");
		sole_files = 0;
	}
	/* THE ALARM CHOSEN, NOT ITS MACHINE's FIRST, sec 2025: kept by the
	 * machine's name, the clock's chosen and a refill that moved the RAID
	 * above chose the laptop's first, and Mark seen marked the wake. */
	{
		fzn_alarms_view w(node, nullptr);
		auto *t = w.findChild<QTableWidget *>();
		CHECK(w.refresh() && t && t->rowCount() == 3 && w.rows().value(1).contains("clock"), "fixture: the clock second");
		w.select(1);
		raid_unseen = 1;
		CHECK(w.refresh() && w.rows().value(2).contains("clock") && t && t->currentRow() == 2,
		      "a refill chose the machine's first alarm, not the one chosen");
		last_seen[0] = '\0';
		CHECK(w.mark_seen() && !strcmp(last_seen, LAPTOP " fzn.clock seen"), "Mark seen marked another of the machine's alarms");
		raid_unseen = 0;
		CHECK(w.refresh() && w.rows().value(1).contains("clock"), "fixture: the clock second again");
		/* AND STILL IT once another of that machine's has gone. */
		wake_gone = 1;
		CHECK(w.refresh() && w.rows().size() == 2 && w.rows().value(0).contains("clock") && t && t->currentRow() == 0,
		      "the alarm chosen was let go as another of its machine's went");
		wake_gone = 0;
		CHECK(w.refresh() && w.rows().value(1).contains("clock"), "fixture: the clock second once more");
		w.select(1);
		clock_gone = 1;
		QPushButton *mark = nullptr;
		for (QPushButton *b : w.findChildren<QPushButton *>())
			if (b->text() == QStringLiteral("Mark seen"))
				mark = b;
		last_seen[0] = '\0';
		CHECK(w.refresh() && t && t->currentRow() < 0 && mark && !mark->isEnabled() && !w.mark_seen() && !last_seen[0],
		      "the clock's alarm gone left another of the machine's chosen");
		clock_gone = 0;
	}
	fzn_test_shot(&v, "alarms_view");

	if (failures) {
		fprintf(stderr, "alarms_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("alarms_view_test: all %d checks passed\n", checks);
	return 0;
}
