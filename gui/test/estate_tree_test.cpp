/*
 * estate_tree_test -- the estate's machines and their peers, sec 1820,
 * against a scripted node: two peers of one machine grouped under it, a
 * backup machine held and silent read as waking and as one that may switch
 * itself off, its alarm counted; the flat peers view; a program's filter,
 * its column and the "All machines" row; keeping a machine up and letting
 * it go asked of the node by the peer's key; a node that does not answer.
 */

#include "../estate_tree.h"
#include "shot.h"

#include <QApplication>
#include <QTreeWidget>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                      \
	do {                                                                                   \
		checks++;                                                                      \
		if (!(cond)) {                                                                 \
			failures++;                                                            \
			fprintf(stderr, "  FAIL estate_tree_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                              \
	} while (0)

#define SELF "aaaaaaaaaaaaaaaa000000000000000000000000000000000000000000000001"
#define SNURRA "bbbbbbbbbbbbbbbb000000000000000000000000000000000000000000000002"
#define BACKUP "fedcba9876543210000000000000000000000000000000000000000000000003"
#define DESK_M "1111111111111111"
#define BACKUP_M "2222222222222222"

static int silent;
static char last_hold[128];

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (silent)
		return 0;
	if (!strcmp(line, "get identity"))
		return (size_t)snprintf(reply, cap, "ok " SELF " " SELF "\n");
	if (!strcmp(line, "list sibling 0"))
		return (size_t)snprintf(reply, cap, "ok 2 0 " SNURRA ",-,paired,9,- " BACKUP ",192.0.2.3:4000,paired,9,backup03\n");
	if (!strcmp(line, "list machine"))
		return (size_t)snprintf(reply, cap, "ok 3 " DESK_M "," SELF " " DESK_M "," SNURRA " " BACKUP_M "," BACKUP "\n");
	if (!strcmp(line, "get setting host=" SELF " host/name"))
		return (size_t)snprintf(reply, cap, "ok host desk\n");
	if (!strcmp(line, "get setting host=" SNURRA " host/program"))
		return (size_t)snprintf(reply, cap, "ok host snurra\n");
	if (!strcmp(line, "get setting host=" BACKUP " host/name"))
		return (size_t)snprintf(reply, cap, "ok host backup03\n");
	if (!strcmp(line, "get setting host=" BACKUP " host/idle-off"))
		return (size_t)snprintf(reply, cap, "ok host 1800\n");
	if (!strcmp(line, "get setting host=" BACKUP " host/wake"))
		return (size_t)snprintf(reply, cap, "ok host lan%%20aa:bb:cc:dd:ee:ff\n");
	if (!strncmp(line, "get setting ", 12))
		return (size_t)snprintf(reply, cap, "ok absent\n");
	if (!strcmp(line, "get hostup fedcba9876543210"))
		return (size_t)snprintf(reply, cap, "ok held 1700003600 1 400\n");
	if (!strncmp(line, "get hostup ", 11))
		return (size_t)snprintf(reply, cap, "ok idle - 5\n");
	if (!strcmp(line, "list alarm 0"))
		return (size_t)snprintf(reply, cap, "ok 0 1 0 fedcba9876543210,fzn.files,error,1700000000,0,no%%20store\n");
	if (!strncmp(line, "add hostup ", 11) || !strncmp(line, "remove hostup ", 14)) {
		snprintf(last_hold, sizeof last_hold, "%s", line);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	return (size_t)snprintf(reply, cap, "unsupported\n");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_estate_tree v(node, nullptr);
	auto *tree = v.findChild<QTreeWidget *>();
	QString told_machine = QStringLiteral("unset");

	v.on_chosen([&](const QString &m, const QString &) { told_machine = m; });
	CHECK(v.refresh(), "the estate was not read");
	const QStringList l = v.lines();
	CHECK(l.size() == 5, "not two machines with three peers under them");
	CHECK(l.value(0).startsWith("desk | this machine"), "this machine not named and said");
	CHECK(l.value(1).startsWith("  desk, this one") && l.value(2).startsWith("  a peer bbbbbbbb (snurra) | heard"),
	      "two peers of one machine not grouped under it");
	CHECK(l.value(3).startsWith("backup03 | waking, held by 1 until") && l.value(3).contains("may switch itself off after")
	              && l.value(3).endsWith("1 alarm, the worst error"),
	      "a held, silent machine with an idle time and an alarm not said so");
	CHECK(v.status() == QStringLiteral("2 machines with 3 peers."), "the count is not in words");
	for (const QString &s : l)
		CHECK(!s.contains("host", Qt::CaseInsensitive), "the tree says host, which has meant both");

	v.show_peers(true);
	CHECK(v.lines().size() == 3 && v.lines().value(2).startsWith("backup03 | silent"),
	      "the peers view is not the three peers, flat");
	v.show_peers(false);

	/* A PROGRAM'S OWN: its filter, its column, its All row. */
	v.show_program("snurra");
	CHECK(v.lines().size() == 3 && tree && tree->topLevelItem(0)->child(0)->foreground(0).color()
	                                                != tree->topLevelItem(0)->child(1)->foreground(0).color(),
	      "the filter did not hide a machine without the program and grey another program's peer");
	v.show_program(QString());
	const int raid = v.add_column("Array");
	v.set_cell(BACKUP_M, raid, "RAID 6 degraded", 2);
	CHECK(tree && tree->topLevelItem(1)->text(3) == QStringLiteral("Warning: RAID 6 degraded"),
	      "a program's cell lost its severity's word");
	v.set_allow_all(true);
	CHECK(v.lines().value(0) == QStringLiteral("All machines |  | "), "no All machines row");
	v.set_allow_all(false);

	/* KEPT UP AND LET GO, by the peer's key. */
	v.choose(BACKUP_M);
	CHECK(told_machine == QStringLiteral(BACKUP_M), "the chosen machine was not told");
	CHECK(v.keep_up(3600) && !strcmp(last_hold, "add hostup fedcba9876543210 kept-up 3600"),
	      "keeping a machine up did not hold its peer");
	CHECK(v.let_go() && !strcmp(last_hold, "remove hostup fedcba9876543210 kept-up"),
	      "letting it go did not release that hold");

	silent = 1;
	CHECK(!v.refresh() && v.status() != QStringLiteral("No machine known yet."),
	      "a node that does not answer read as no machine");
	silent = 0;
	v.refresh();
	fzn_test_shot(&v, "estate_tree");

	if (failures) {
		fprintf(stderr, "estate_tree_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("estate_tree_test: all %d checks passed\n", checks);
	return 0;
}
