/*
 * estate_tree_test -- the estate's machines and their peers, sec 1820,
 * against a scripted node: two peers of one machine grouped under it, a
 * backup machine held and silent read as waking and as one that may switch
 * itself off, its alarm counted; the flat peers view; a program's filter,
 * its column and the "All machines" row; keeping a machine up and letting
 * it go asked of the node by the peer's key; a node that does not answer.
 * And the same rows in C (local/estate.h, sec 1825): the caller's room, told
 * when short; each row a line and back; a tree with no ask offering no hold.
 */

#include "../estate_tree.h"
#include "../contrast.h"
#include "../rpc_ask.h"
#include "shot.h"
#include "../menu_exec.h"

#include <QLineEdit>
#include <QApplication>
#include <QCoreApplication>
#include <QPushButton>
#include <QDateTime>
#include <QTreeWidget>
#include <QMouseEvent>
#include <QElapsedTimer>

#include <stdio.h>
#include <vector>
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
#define BACKUP_ROOT "dbdbdbdb00000000000000000000000000000000000000000000000000000004"
#define DESK_M "1111111111111111"
#define BACKUP_M "2222222222222222"

static int silent, marked_lost;
static char last_hold[128];
/* BACKUP IN CHARGE, two of three needed (sec 1937): taking it out offers a lower k. */
static int backup_in_charge;
static char k_asked[32];
/* THE DAY SOMETHING GOES WRONG (fuzzypickles, item 4): backup03 alone in charge, this device
 * not; what marking lost answers; a take-out refused. */
static int only_backup_in_charge, revoke_refused;
static const char *lost_reply;
/* WHAT A LOST DEVICE SET AFTER ITS LINE, undone here: its name among it. */
static int name_undone;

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
	if (!strcmp(line, "get setting host=" BACKUP " host/name") && name_undone)
		return (size_t)snprintf(reply, cap, "ok absent\n");
	if (!strcmp(line, "get setting host=" BACKUP " host/name"))
		return (size_t)snprintf(reply, cap, "ok host backup03\n");
	if (!strcmp(line, "get setting host=" BACKUP " host/idle-off"))
		return (size_t)snprintf(reply, cap, "ok host 1800\n");
	if (!strcmp(line, "get setting host=" BACKUP " host/wake"))
		return (size_t)snprintf(reply, cap, "ok host lan%%20aa:bb:cc:dd:ee:ff\n");
	/* BACKUP IN CHARGE AS A KEY OF ITS OWN, which it says (sec 1949). */
	if (!strcmp(line, "get setting host=" BACKUP " host/acts-as"))
		return (size_t)snprintf(reply, cap, "ok host " BACKUP_ROOT "\n");
	if (!strncmp(line, "get setting ", 12))
		return (size_t)snprintf(reply, cap, "ok absent\n");
	if (!strcmp(line, "get hostup fedcba9876543210"))
		return (size_t)snprintf(reply, cap, "ok held 1700003600 1 400\n");
	if (!strncmp(line, "get hostup ", 11))
		return (size_t)snprintf(reply, cap, "ok idle - 5\n");
	if (!strcmp(line, "list alarm 0"))
		return (size_t)snprintf(reply, cap, "ok 0 1 0 fedcba9876543210,fzn.files,error,1700000000,0,no%%20store\n");
	if (!strcmp(line, "list lost 0"))
		return (size_t)snprintf(reply, cap, marked_lost ? "ok 0 1 0 " BACKUP ",1700000000,none\n" : "ok 0 0 0\n");
	if (!strncmp(line, "add lost machine ", 17) || !strncmp(line, "remove lost machine ", 20)) {
		snprintf(last_hold, sizeof last_hold, "%s", line);
		marked_lost = line[0] == 'a';
		if (marked_lost && lost_reply)
			return (size_t)snprintf(reply, cap, "%s", lost_reply);
		return (size_t)snprintf(reply, cap, marked_lost ? "ok 1 0 2 3 acting\n" : "ok 1 0 0 4 -\n");
	}
	if (!strcmp(line, "get trusted-k"))
		return (size_t)snprintf(reply, cap, backup_in_charge ? "ok 2 3 2 1\n" : "ok 1 2 1 1\n");
	if (!strcmp(line, "list root") && only_backup_in_charge)
		return (size_t)snprintf(reply, cap, only_backup_in_charge == 2 ? "ok 1 0\n" : "ok 1 1 " BACKUP_ROOT "\n");
	if (!strcmp(line, "list root"))
		/* AS A NODE LISTS THEM: a key marked lost here is no longer among the roots standing. */
		return (size_t)snprintf(reply, cap, backup_in_charge && !marked_lost ? "ok 2 3 " SELF ",acting " BACKUP_ROOT " " SNURRA "\n"
		                                                     : "ok 1 2 " SELF ",acting " SNURRA "\n");
	if (!strncmp(line, "set trusted-k ", 14)) {
		snprintf(k_asked, sizeof k_asked, "%s", line + 14);
		return (size_t)snprintf(reply, cap, "ok 2\n");
	}
	if (!strncmp(line, "add root ", 9)) {
		snprintf(last_hold, sizeof last_hold, "%s", line);
		return (size_t)snprintf(reply, cap, "ok %s\n", line + 9);
	}
	if (!strncmp(line, "revoke machine ", 15) && revoke_refused)
		return (size_t)snprintf(reply, cap, "error this node holds no key that stands as a root\n");
	if (!strncmp(line, "revoke machine ", 15)) {
		snprintf(last_hold, sizeof last_hold, "%s", line);
		return (size_t)snprintf(reply, cap, "ok 2 0\n");
	}
	/* A MACHINE'S SETTINGS, sec 1946: written to its peer by key. */
	if (!strncmp(line, "set setting host=", 17) || !strncmp(line, "remove setting host=", 20)) {
		snprintf(last_hold, sizeof last_hold, "%s", line);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "set hostup fedcba9876543210 off")) {
		snprintf(last_hold, sizeof last_hold, "%s", line);
		return (size_t)snprintf(reply, cap, "ok held 2\n");
	}
	if (!strncmp(line, "add hostup ", 11) || !strncmp(line, "remove hostup ", 14)
	    || !strncmp(line, "set hostup ", 11)) {
		snprintf(last_hold, sizeof last_hold, "%s", line);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	return (size_t)snprintf(reply, cap, "unsupported\n");
}

/* AN ESTATE OF 41 PEERS: this one and forty siblings, past the 32 the
 * sibling struct keeps (sec 1825). */
static size_t many(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (!strcmp(line, "get identity"))
		return (size_t)snprintf(reply, cap, "ok " SELF " " SELF "\n");
	if (!strcmp(line, "list sibling 0")) {
		size_t at = (size_t)snprintf(reply, cap, "ok 40 0");
		for (int i = 0; i < 40 && at < cap; i++)
			at += (size_t)snprintf(reply + at, cap - at, " %064x,-,paired,9,-", i + 1);
		at += (size_t)snprintf(reply + at, cap - at, "\n");
		return at;
	}
	return (size_t)snprintf(reply, cap, "ok absent\n");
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
	CHECK(l.value(1).startsWith("  desk, this one") && l.value(2).startsWith("  no name, key bbbbbbbb (snurra) | answering"),
	      "two peers of one machine not grouped under it");
	CHECK(l.value(3).startsWith("backup03 | waking, held by 1 until") && l.value(3).contains("may switch itself off after")
	              && l.value(3).endsWith("1 alarm, the worst error"),
	      "a held, silent machine with an idle time and an alarm not said so");
	CHECK(v.status() == QStringLiteral("2 machines with 3 peers."), "the count is not in words");
	for (const QString &s : l)
		CHECK(!s.contains("host", Qt::CaseInsensitive), "the tree says host, which has meant both");

	v.show_peers(true);
	CHECK(v.lines().size() == 3 && v.lines().value(2).startsWith("backup03 | no answer for"),
	      "the peers view is not the three peers, flat");
	v.show_peers(false);

	/* A PROGRAM'S OWN: its filter, its column, its All row. */
	v.show_program("snurra");
	CHECK(v.lines().size() == 3 && tree && tree->topLevelItem(0)->child(0)->foreground(0).color()
	                                                != tree->topLevelItem(0)->child(1)->foreground(0).color(),
	      "the filter did not hide a machine without the program and grey another program's peer");
	/* GREY, AND STILL READ (fuzzypickles' a11y walk). */
	CHECK(tree && fzn_contrast(tree->topLevelItem(0)->child(0)->foreground(0).color(), v.palette().color(QPalette::Base)) >= FZN_CONTRAST_LEAST
	              && fzn_contrast(tree->topLevelItem(0)->child(1)->foreground(0).color(), v.palette().color(QPalette::Base)) >= FZN_CONTRAST_LEAST,
	      "another program's peer was greyed past reading");
	v.show_program(QString());
	const int raid = v.add_column("Array");
	v.set_cell(BACKUP_M, raid, "RAID 6 degraded", 2);
	CHECK(tree && tree->topLevelItem(1)->text(3) == QStringLiteral("Warning: RAID 6 degraded"),
	      "a program's cell lost its severity's word");
	v.set_allow_all(true);
	CHECK(v.lines().value(0) == QStringLiteral("All machines |  | "), "no All machines row");
	/* AND BACK TO IT by name of nothing (diskcfgd, inbox 20261215T0530Z),
	 * as when a chosen machine leaves the estate. */
	v.choose(BACKUP_M);
	CHECK(told_machine == QStringLiteral(BACKUP_M), "a machine was not chosen beside the All row");
	v.choose(QString());
	CHECK(told_machine.isEmpty() && tree && tree->currentItem() == tree->topLevelItem(0),
	      "choosing nothing did not choose All machines");
	v.set_allow_all(false);

	/* KEPT UP AND LET GO, by the peer's key. */
	v.choose(BACKUP_M);
	CHECK(told_machine == QStringLiteral(BACKUP_M), "the chosen machine was not told");
	CHECK(v.keep_up(3600) && !strcmp(last_hold, "add hostup fedcba9876543210 kept-up 3600"),
	      "keeping a machine up did not hold its peer");
	CHECK(v.let_go() && !strcmp(last_hold, "remove hostup fedcba9876543210 kept-up"),
	      "letting it go did not release that hold");
	CHECK(v.turn(true) && !strcmp(last_hold, "set hostup fedcba9876543210 on") && v.turn(false)
	              && !strcmp(last_hold, "set hostup fedcba9876543210 off")
	              && v.status().startsWith("Not switched off: 2 holds keep it up"),
	      "turning a machine on and off was not asked of the node by its peer's key, or holds not said");

	/* EVERY INPUT NAMED, the setting's words too before any is typed (fuzzypickles, 20261223T1420Z). */
	for (QLineEdit *e : v.findChildren<QLineEdit *>())
		CHECK(!e->accessibleName().isEmpty() && !e->objectName().isEmpty(), "an input of the machine list has no name");

	/* AN ACTION WHERE ITS PROGRAM RUNS (diskcfgd, 20261223T1345Z): snurra runs on the desk, not the backup. */
	v.add_action_where(QStringLiteral("snurra"), QStringLiteral("Play here"), [](const QString &, const QString &) {});
	CHECK(!v.action_enabled(QStringLiteral("Play here")), "an action was offered on a machine its program does not run on");
	v.choose(DESK_M);
	CHECK(v.action_enabled(QStringLiteral("Play here")), "an action was not offered on a machine its program runs on");
	v.choose(BACKUP_M);

	/* ITS SETTINGS, sec 1946: the built-in two and a program's, read from its peer and written to it. */
	v.add_setting({ QStringLiteral("raid/scrub"), QStringLiteral("Scrubs its arrays"), { QString(), QStringLiteral("weekly") },
	                { QStringLiteral("never"), QStringLiteral("weekly") } });
	CHECK(v.settings().size() == 3 && v.settings().value(0).startsWith("Switches itself off")
	              && v.settings().value(2) == QStringLiteral("Scrubs its arrays"),
	      "the built-in settings and a program's are not offered, in order");
	CHECK(v.setting("host/idle-off") == QStringLiteral("1800"), "the machine's idle time was not read from its peer");
	CHECK(v.setting("host/wake") == QStringLiteral("lan aa:bb:cc:dd:ee:ff"), "how it is woken was not read, unescaped");
	CHECK(v.set_setting("host/idle-off", "3600") && !strcmp(last_hold, "set setting host=" BACKUP " host/idle-off 3600")
	              && v.status() == QStringLiteral("Set on the machine."),
	      "the idle time was not set on the machine's peer");
	CHECK(v.set_setting("raid/scrub", "") && !strcmp(last_hold, "remove setting host=" BACKUP " raid/scrub"),
	      "a program's setting was not taken away");

	/* LOST OR STOLEN (sec 1831): asked since when, and nothing marked until
	 * that is answered; marked, the row says so, what is left to do is said,
	 * and the same place takes it back. Never offered for this machine. */
	{
		QString want;
		QStringList shown;
		QString in_menu;
		fzn_menu_set_exec([&](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
			/* A HOST THAT POLLS while the question is asked (fuzzypickles): it stays. */
			for (QAction *a : menu->actions())
				if (a->text() == QStringLiteral("Take it out for good") && v.refresh())
					in_menu = v.status();
			for (QAction *a : menu->actions()) {
				shown.append(a->text());
				if (a->text().startsWith(QStringLiteral("Lost or stolen")) || a->text() == want)
					return a;
			}
			return nullptr;
		});
		last_hold[0] = '\0';
		v.show();
		app.processEvents();
		const QPoint at = tree->visualItemRect(tree->topLevelItem(1)).center();
		tree->customContextMenuRequested(at);
		CHECK(!last_hold[0] && v.status().startsWith("Not marked"), "a machine was marked lost before it was said since when");
		want = QStringLiteral("I do not know: keep nothing it did");
		tree->customContextMenuRequested(at);
		CHECK(!strcmp(last_hold, "add lost machine " BACKUP " none") && v.lines().value(3).contains("marked as lost")
		              && v.status().contains("each of your other devices") && v.status().contains("from 2 devices"),
		      "a machine was not marked lost, or what is left to do is not said");
		CHECK(v.actions().contains("It was found") && !v.actions().contains("Lost or stolen..."),
		      "a machine marked lost is not offered to be found");
		/* THE ANSWER KEPT through a refresh, and THE NAME IT HAD where what it set since is undone. */
		{
			const QString answered = v.status();
			name_undone = 1;
			CHECK(v.refresh() && v.status() == answered, "a refresh took the answer to marking it lost away");
			CHECK(v.lines().value(3).startsWith("backup03 |"), "a machine marked lost lost its name with what it set");
			name_undone = 0;
		}
		/* AND ONE THAT WILL NOT TURN UP: asked first, then out for every device. */
		want = QStringLiteral("It will not turn up...");
		last_hold[0] = '\0';
		tree->customContextMenuRequested(at);
		CHECK(!last_hold[0] && v.status().startsWith("Not taken out") && shown.contains("Take it out for good"),
		      "a machine was taken out for good by one press");
		CHECK(in_menu.startsWith("Take it out for all your devices?"), "a refresh took the question away while it was asked");
		CHECK(v.take_out() && !strcmp(last_hold, "revoke machine " BACKUP) && v.status().startsWith("Taken out:"),
		      "a machine that will not turn up is not taken out for every device");
		/* IN CHARGE, two of three needed: the lower k offered beside it, and asked with it. */
		CHECK(!v.lower_offered() && !k_asked[0], "a lower k is offered for a machine nobody put in charge");
		/* IN CHARGE WHEN IT WAS MARKED: listed among the roots no more once marked (fuzzypickles). */
		backup_in_charge = 1;
		CHECK(!v.lower_offered(), "a lower k is offered for one put in charge only after it was marked");
		want = QStringLiteral("It was found");
		tree->customContextMenuRequested(at);
		CHECK(!marked_lost && v.mark_lost(0, true) && marked_lost, "the machine was not found and marked lost again");
		CHECK(v.lower_offered() == 1u, "no lower k is offered beside taking out one in charge when it was marked");
		CHECK(v.take_out(v.lower_offered()) && !strcmp(k_asked, "1") && v.status().contains("asked: it holds once"),
		      "the lower k was not asked beside taking it out, or not said");
		backup_in_charge = 0;
		want = QStringLiteral("It was found");
		tree->customContextMenuRequested(at);
		CHECK(!strcmp(last_hold, "remove lost machine " BACKUP) && !v.lines().value(3).contains("lost"),
		      "a machine found is still marked");
		shown.clear();
		tree->customContextMenuRequested(tree->visualItemRect(tree->topLevelItem(0)).center());
		CHECK(shown.contains("Turn on") && !shown.contains("Lost or stolen..."), "this machine is offered to be marked lost");
		v.choose(BACKUP_M);
		const qint64 now = QDateTime::currentSecsSinceEpoch();
		last_hold[0] = '\0';
		CHECK(!v.take_out() && !last_hold[0], "one nobody marked lost is taken out");
		CHECK(v.mark_lost(3600) && qAbs(QString(last_hold).section("since=", 1).toLongLong() - (now - 3600)) < 5
		              && v.mark_found(),
		      "an hour out of hand is not a time an hour ago");

		/* THE ONLY ONE IN CHARGE, said beforehand (fuzzypickles, the day something goes wrong,
		 * item 4): this machine alone, backup03 offered and put in charge by its key. */
		CHECK(v.refresh() && v.alone_said().startsWith("Only this device is in charge.") && v.alone_said().contains("backup03")
		              && v.alone_offered() == QStringLiteral(BACKUP),
		      "one machine alone in charge, with another there, was not said with whom to put in charge");
		last_hold[0] = '\0';
		CHECK(v.put_in_charge() && !strcmp(last_hold, "add root " BACKUP) && v.status().startsWith("backup03 is in charge too"),
		      "the device offered was not put in charge by its key");
		backup_in_charge = 1;
		CHECK(v.refresh() && v.alone_said().isEmpty() && v.alone_offered().isEmpty(),
		      "two machines in charge were said to be one alone");
		backup_in_charge = 0;
		/* FROM THE OTHER SIDE: backup03 alone, said, and nothing offered here, where it is done there. */
		only_backup_in_charge = 1;
		CHECK(v.refresh() && v.alone_said().startsWith("Only backup03 is in charge.") && v.alone_offered().isEmpty()
		              && !v.put_in_charge(),
		      "another machine alone in charge was not said, or offered from here");
		/* AND LOST: nobody left in charge, the way that works named, nothing that cannot be. */
		only_backup_in_charge = 2;
		lost_reply = "ok 1 0 0 0 -\n";
		v.choose(BACKUP_M);
		CHECK(v.mark_lost(0) && v.status().contains("only device in charge") && v.status().contains("restore the backup")
		              && v.status().contains("say it was found") && !v.status().contains("press it again"),
		      "the only one in charge marked lost did not name the way out, or named one that cannot be");
		CHECK(v.status().contains("Lost just now") && v.status().contains("back where you started"),
		      "the way out did not say to mark it again as lost just now (fuzzypickles, 2026-12-24)");
		shown.clear();
		want = QStringLiteral("It will not turn up...");
		tree->customContextMenuRequested(at);
		CHECK(!shown.contains("Take it out for good") && v.status().contains("restore the backup"),
		      "taking out for every device was offered where nobody in charge is left");
		/* REFUSED ANYWAY: the node's words and the window's, a sentence each. */
		revoke_refused = 1;
		CHECK(!v.take_out() && v.status() == QStringLiteral("Not taken out: this node holds no key that stands as a root. "
		                                                    "It is refused on this device and no other."),
		      "a refused take-out ran the node's words into the window's");
		revoke_refused = 0;
		lost_reply = nullptr;
		only_backup_in_charge = 0;
		CHECK(v.mark_found(), "the machine was not found again");
		fzn_menu_set_exec(nullptr);
	}

	/* A PRESS HELD (sec 1541, fuzzypickles 20261214T0125Z): a phone's long
	 * press opens the machine menu where it began, on that row; a tap does
	 * not. */
	if (tree && tree->topLevelItemCount() > 1) {
		int opened = 0;
		fzn_menu_set_exec([&opened](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
			opened++;
			for (QAction *a : menu->actions())
				if (a->text() == "Turn on")
					return a;
			return nullptr;
		});
		v.show();
		app.processEvents();
		const QPoint at = tree->visualItemRect(tree->topLevelItem(1)).center();
		QMouseEvent down(QEvent::MouseButtonPress, at, tree->viewport()->mapToGlobal(at), Qt::LeftButton,
		                 Qt::LeftButton, Qt::NoModifier);
		QMouseEvent up(QEvent::MouseButtonRelease, at, tree->viewport()->mapToGlobal(at), Qt::LeftButton,
		               Qt::NoButton, Qt::NoModifier);
		QElapsedTimer held;

		last_hold[0] = '\0';
		QApplication::sendEvent(tree->viewport(), &down);
		QApplication::sendEvent(tree->viewport(), &up);
		held.start();
		while (held.elapsed() < 900)
			app.processEvents(QEventLoop::AllEvents, 50);
		CHECK(opened == 0, "a tap opened the machine menu");
		QApplication::sendEvent(tree->viewport(), &down);
		held.restart();
		while (held.elapsed() < 1200 && !opened)
			app.processEvents(QEventLoop::AllEvents, 50);
		QApplication::sendEvent(tree->viewport(), &up);
		CHECK(opened == 1 && !strcmp(last_hold, "set hostup fedcba9876543210 on"),
		      "a held press did not open the menu on the row pressed");
		fzn_menu_set_exec(nullptr);
	}

	/* THE ROWS IN C: short room told, then all three; each a line and back. */
	{
		fzn_gui_rpc g;
		fzn_rpc_estate_row_t rows[3], back;
		char line[FZN_RPC_ESTATE_LINE_MAX];
		size_t n = 0, len;

		fzn_gui_rpc_init(&g, node, nullptr);
		CHECK(fzn_rpc_estate_rows(&g.c, rows, 1, &n) == FZN_RPC_ERR_BUFFER_TOO_SMALL && n == 3
		              && rows[0].self && !strcmp(rows[0].name, "desk"),
		      "short room was not told how many, or the first row not written");
		CHECK(fzn_rpc_estate_rows(&g.c, rows, 3, &n) == FZN_RPC_OK && n == 3 && !strcmp(rows[2].name, "backup03")
		              && !strcmp(rows[2].machine, BACKUP_M) && rows[2].holds == 1 && rows[2].idle_off_s == 1800
		              && rows[2].wakeable && rows[2].alarms == 1 && !strcmp(rows[2].worst, "error")
		              && !strcmp(rows[2].address, "192.0.2.3:4000") && rows[1].heard_s == 5,
		      "the C rows are not the tree's");
		snprintf(rows[1].name, sizeof rows[1].name, "-");
		rows[1].lost = 1;
		snprintf(rows[1].program, sizeof rows[1].program, "a, b%% c");
		for (size_t i = 0; i < 3; i++) {
			len = fzn_rpc_estate_row_line(&rows[i], line, sizeof line);
			CHECK(len && !memchr(line, '\n', len) && fzn_rpc_estate_row_read(line, len, &back)
			              && !memcmp(&back, &rows[i], sizeof back),
			      "a row did not come back from its line");
		}
		CHECK(!fzn_rpc_estate_row_read("zz -", 4, &back), "a line that is not a row was read");
		/* ONE WRITTEN BEFORE `lost` WAS KNOWN, a word shorter. */
		len = fzn_rpc_estate_row_line(&rows[0], line, sizeof line);
		CHECK(fzn_rpc_estate_row_read(line, len - 2, &back) && !back.lost, "an older line was not read");
		fzn_rpc_machine_t m[1];
		fzn_rpc_sibling_list_resp_t *sib = new fzn_rpc_sibling_list_resp_t;
		CHECK(fzn_rpc_machines(&g.c, m, 1, &n) == FZN_RPC_ERR_BUFFER_TOO_SMALL && n == 3,
		      "the machine list stopped at the room and said nothing");
		CHECK(fzn_rpc_sibling_list(&g.c, sib) == FZN_RPC_OK && sib->count == 2 && sib->total == 2,
		      "the sibling list did not say how many");
		delete sib;
		CHECK(fzn_estate_row_of(rows[2]).name == QStringLiteral("backup03"), "a C row did not become the tree's");
	}

	/* PAST 32 SIBLINGS: every one read, the old struct saying its total. */
	{
		fzn_gui_rpc g;
		fzn_gui_siblings all;
		std::vector<fzn_rpc_estate_row_t> rows(41);
		fzn_rpc_sibling_list_resp_t *kept = new fzn_rpc_sibling_list_resp_t;
		size_t n = 0;

		fzn_gui_rpc_init(&g, many, nullptr);
		CHECK(fzn_gui_sibling_list(&g.c, &all) == FZN_RPC_OK && all.count == 40, "a view stopped short of forty siblings");
		CHECK(fzn_rpc_sibling_list(&g.c, kept) == FZN_RPC_OK && kept->count == FZN_RPC_SIBLING_LIST_MAX
		              && kept->total == 40,
		      "the capped list did not say there were more");
		CHECK(fzn_rpc_estate_rows(&g.c, rows.data(), rows.size(), &n) == FZN_RPC_OK && n == 41,
		      "the estate's rows stopped short of forty-one peers");
		delete kept;
	}

	/* WITH NO ASK, no hold it could only fail (raidcfgd, 1800Z); its own kept. */
	{
		fzn_estate_tree fed(nullptr, nullptr);

		fed.add_action("Check the array", [](const QString &, const QString &) {});
		CHECK(v.actions().size() == 6 && fed.actions() == QStringList(QStringLiteral("Check the array")),
		      "a tree with no ask offered keeping up or letting go");
	}

	silent = 1;
	CHECK(!v.refresh() && v.status() != QStringLiteral("No machine known yet."),
	      "a node that does not answer read as no machine");
	silent = 0;
	v.refresh();
	fzn_test_shot(&v, "estate_tree");

	/* ITS ROWS WHERE THEY WERE whichever view is chosen, and the state whole at a
	 * phone's width. */
	{
		fzn_estate_tree w(node, nullptr);
		auto *tree = w.findChild<QTreeWidget *>();
		QPushButton *machines = nullptr, *peers = nullptr;

		for (QPushButton *b : w.findChildren<QPushButton *>())
			if (b->text() == QStringLiteral("Machines") || b->text() == QStringLiteral("Peers"))
				(b->text() == QStringLiteral("Machines") ? machines : peers) = b;
		w.refresh();
		w.resize(300, 480);
		w.show();
		QCoreApplication::processEvents();
		const int at = tree->mapTo(&w, QPoint(0, 0)).y();

		peers->click();
		QCoreApplication::processEvents();
		machines->click();
		QCoreApplication::processEvents();
		CHECK(tree->mapTo(&w, QPoint(0, 0)).y() == at, "choosing a view moved the rows under the next click");
		CHECK(tree->columnWidth(0) < tree->viewport()->width() * 3 / 4, "the name takes the state's room");
		w.show_machines_only(true);
		QCoreApplication::processEvents();
		CHECK(machines->isHidden() && peers->isHidden() && !w.lines().join('\n').contains("\n  ")
		              && !w.status().contains("peer"),
		      "machines alone, and peers are still spoken of");
		w.hide();
	}
	if (failures) {
		fprintf(stderr, "estate_tree_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("estate_tree_test: all %d checks passed\n", checks);
	return 0;
}
