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
#include "many_hosts.h"
#include "sole_node.h"
#include "../contrast.h"
#include "../rpc_ask.h"
#include "shot.h"
#include "../menu_exec.h"
#include "late_press.h"

#include <QLineEdit>
#include <QApplication>
#include <QCoreApplication>
#include <QPushButton>
#include <QDateTime>
#include <QComboBox>
#include <QTreeWidget>
#include <QMouseEvent>
#include <QElapsedTimer>
#include <QHeaderView>
#include <QScrollBar>
#include <QThread>
#include <QTimer>
#include <QMenu>

#include <functional>

#include <atomic>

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
#define NAS "dddddddddddddddd000000000000000000000000000000000000000000000005"
#define NAS_M "3333333333333333"

/* A THIRD MACHINE, and backup03 taken out of the estate (sec 2198). */
static int nas_there, backup_out;
static int no_alarm;
static int no_wake; /* nothing says how backup03 is switched on from afar */
static int silent, marked_lost;
static char last_hold[128];
/* BACKUP IN CHARGE, two of three needed (sec 1937): taking it out offers a lower k. */
static int backup_in_charge;
static char k_asked[32];
/* THE DAY SOMETHING GOES WRONG (fuzzypickles, item 4): backup03 alone in charge, this device
 * not; what marking lost answers; a take-out refused. */
static int only_backup_in_charge, revoke_refused, out_waits;
static const char *lost_reply;
/* A MACHINE MADE TO RING (sec 2183): how the node says that stands, and the end of its row. */
static const char *ring_state = "asking,0,-,-,-,0";
/* AND WHETHER BACKUP MAKES THIS ONE RING NO MORE (sec 2194). */
static const char *ring_held = "";
static int backup_placed; /* its position held here, sec 2190 */
/* THE BACKUP GONE FROM THE ESTATE, sec 2025. */
static int backup_gone;
/* WHAT A LOST DEVICE SET AFTER ITS LINE, undone here: its name among it. */
static int name_undone;
/* JOINING (sec 1992): this host's own address, set or not; joined, it serves as ROOT and backup03
 * answers; the card the node was handed in its staged file. */
#define ROOT "cccccccc00000000000000000000000000000000000000000000000000000005"
static int own_address, joined;
static char join_asked[256], join_card[256];

/* ASKED OFF THE WINDOW'S THREAD, counted: a program's own ask not said safe there never is. */
static std::atomic<int> off_window{ 0 };

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (QCoreApplication::instance() && QThread::currentThread() != QCoreApplication::instance()->thread())
		off_window++;
	if (silent)
		return 0;
	if (!strcmp(line, "get identity"))
		return (size_t)snprintf(reply, cap, joined ? "ok " SELF " " ROOT "\n" : "ok " SELF " " SELF "\n");
	if (!strcmp(line, "get prekey")) {
		size_t at = (size_t)snprintf(reply, cap, "ok ");
		for (int i = 0; i < 138 && at + 3 < cap; i++)
			at += (size_t)snprintf(reply + at, cap - at, "ab");
		return at + (size_t)snprintf(reply + at, cap - at, "\n");
	}
	if (!strncmp(line, "add peer ", 9)) {
		snprintf(last_hold, sizeof last_hold, "%.40s", line);
		return (size_t)snprintf(reply, cap, "ok FZN4:TESTCARD\n");
	}
	if (!strcmp(line, "get setting host net/address"))
		return (size_t)snprintf(reply, cap, own_address ? "ok host 192.0.2.1%%204000\n" : "ok absent\n");
	if (!strncmp(line, "set setting host net/address ", 29)) {
		snprintf(last_hold, sizeof last_hold, "%s", line);
		own_address = 1;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strncmp(line, "add join ", 9)) {
		char path[160];
		FILE *f;

		snprintf(join_asked, sizeof join_asked, "%s", line);
		if (sscanf(line + 9, "%159s", path) == 1 && (f = fopen(path, "r"))) {
			join_card[fread(join_card, 1, sizeof join_card - 1, f)] = '\0';
			fclose(f);
		}
		joined = 1;
		return (size_t)snprintf(reply, cap, "ok " ROOT "\n");
	}
	if (!strcmp(line, "get hostup fedcba9876543210") && joined)
		return (size_t)snprintf(reply, cap, "ok idle - 3\n");
	if (backup_gone && !strcmp(line, "list sibling 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 " SNURRA ",-,paired,9,-\n");
	if (backup_gone && !strcmp(line, "list machine"))
		return (size_t)snprintf(reply, cap, "ok 2 " DESK_M "," SELF " " DESK_M "," SNURRA "\n");
	if (nas_there && !strcmp(line, "list sibling 0"))
		return (size_t)snprintf(reply, cap, "ok 3 0 " SNURRA ",-,paired,9,- " NAS ",-,paired,9,nas " BACKUP ",-,%s,9,backup03\n",
		                        backup_out ? "out" : "paired");
	if (nas_there && !strcmp(line, "list machine"))
		return (size_t)snprintf(reply, cap, "ok 4 " DESK_M "," SELF " " DESK_M "," SNURRA " " NAS_M "," NAS " " BACKUP_M "," BACKUP "\n");
	if (nas_there && !strcmp(line, "get setting host=" NAS " host/name"))
		return (size_t)snprintf(reply, cap, "ok host nas\n");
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
	if (!strcmp(line, "get setting host=" BACKUP " host/wake") && no_wake)
		return (size_t)snprintf(reply, cap, "ok absent\n");
	if (!strcmp(line, "get setting host=" BACKUP " host/wake"))
		return (size_t)snprintf(reply, cap, "ok host lan%%20aa:bb:cc:dd:ee:ff\n");
	/* BACKUP IN CHARGE AS A KEY OF ITS OWN, which it says (sec 1949). */
	if (!strcmp(line, "get setting host=" BACKUP " host/acts-as"))
		return (size_t)snprintf(reply, cap, "ok host " BACKUP_ROOT "\n");
	/* BACKUP PLACED, sec 2190: it keeps its position, and the newest of two is held here. */
	if (backup_placed && !strcmp(line, "get setting host=" BACKUP " location/enabled"))
		return (size_t)snprintf(reply, cap, "ok host on\n");
	if (!strcmp(line, "list location 0"))
		return (size_t)snprintf(reply, cap,
		                        backup_placed ? "ok 2 0 %.16s,1,0,59.1000000,18.1000000,1700001000,-,-,5,5,-,0,- %.16s,2,0,59.3300000,18.0600000,1700003000,-,-,5,5,-,0,-\n"
		                                      : "ok 0 0\n",
		                        BACKUP, BACKUP);
	if (!strncmp(line, "get setting ", 12))
		return (size_t)snprintf(reply, cap, "ok absent\n");
	if (!strcmp(line, "get hostup fedcba9876543210"))
		return (size_t)snprintf(reply, cap, "ok held 1700003600 1 400\n");
	if (!strncmp(line, "get hostup ", 11))
		return (size_t)snprintf(reply, cap, "ok idle - 5\n");
	/* ANOTHER MACHINE'S WORD ABOUT IT, counted on the one it is about (sec 2198). */
	if (!strcmp(line, "list alarm 0") && no_alarm)
		return (size_t)snprintf(reply, cap, "ok 0 0 0\n");
	if (!strcmp(line, "list alarm 0"))
		return (size_t)snprintf(reply, cap, "ok 0 1 0 bbbbbbbbbbbbbbbb,fzn.hostup.wake.fedcba9876543210,error,1700000000,0,backup03%%20is%%20needed\n");
	if (!strcmp(line, "add ring " BACKUP " insist")) {
		snprintf(last_hold, sizeof last_hold, "%s", line);
		return (size_t)snprintf(reply, cap, "ok there," BACKUP ",asking,0,-,-,-,0,backup03\n");
	}
	if (!strcmp(line, "add ring " BACKUP) || !strcmp(line, "remove ring " BACKUP)) {
		snprintf(last_hold, sizeof last_hold, "%s", line);
		return line[0] == 'a' ? (size_t)snprintf(reply, cap, "ok there," BACKUP ",%s,backup03\n", ring_state)
		                      : (size_t)snprintf(reply, cap, "ok 1\n");
	}
	if (!strcmp(line, "list ring 0"))
		return (size_t)snprintf(reply, cap, "ok 0 %d 0 here," SNURRA ",told,100,-,-,-,0,- there," BACKUP ",%s,backup03%s\n", ring_held[0] ? 3 : 2,
		                        ring_state, ring_held);
	if (!strcmp(line, "set ring allowed " BACKUP)) {
		snprintf(last_hold, sizeof last_hold, "%s", line);
		ring_held = "";
		return (size_t)snprintf(reply, cap, "ok 1\n");
	}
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
		/* VOTED OUT AND IN CHARGE STILL, k wanting one more (sec 2026). */
		return (size_t)snprintf(reply, cap, out_waits ? "ok 0 0 1 1\n" : "ok 2 0\n");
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

/* A NODE THAT ANSWERS LATE (netcfgd, 20261225T0100Z): each act and each step of joining waits
 * `late_ms` before the scripted node answers, as a remote one waited on does, and with
 * `late_settings` each setting of a machine read too. The rows and those in charge are read at
 * once. */
static std::atomic<int> late_ms{ 0 };
static std::atomic<bool> late_settings{ false };

static size_t late_node(void *ctx, const char *line, char *reply, size_t cap)
{
	static const char *const slow[] = { "add hostup ", "remove hostup ", "set hostup ", "set setting host=",
		                            "remove setting host=", "add lost machine ", "remove lost machine ",
		                            "add root ", "revoke machine ", "get prekey", "add peer ", "add join " };
	bool late = late_settings && (strstr(line, "host/idle-off") || strstr(line, "host/wake"));

	for (const char *s : slow)
		late = late || !strncmp(line, s, strlen(s));
	if (late && late_ms)
		QThread::msleep((unsigned long)late_ms.load());
	return node(ctx, line, reply, cap);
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

/*
 * AN ESTATE OF THREE HUNDRED, sec 2355: its list left standing as the rounds change what it says,
 * a program's column filled without the list made anew for each cell, one machine found among them
 * by what it is known by, each sort counted, and one thing asked of many at once.
 */
static void hundreds(QApplication &app)
{
	fzn_estate_tree w(many_hosts, nullptr);
	auto *t = w.findChild<QTreeWidget *>();
	auto *find = w.findChild<QLineEdit *>("estate_find");
	QPushButton *with = nullptr, *stop = nullptr;
	const auto machine_of = [&](int i) { return QString::fromLatin1(many_key(i)); };
	const auto tops = [&]() { return t->topLevelItemCount(); };
	const auto id = [&](int i) -> QString {
		for (const fzn_estate_row &r : w.rows())
			if (r.peer == machine_of(i))
				return r.machine.isEmpty() ? r.peer.left(16) : r.machine;
		return QString();
	};
	const auto finished = [&](bool (*until)(const fzn_estate_tree &) = nullptr) {
		QElapsedTimer e;

		e.start();
		while ((until ? !until(w) : w.busy()) && e.elapsed() < 60000)
			app.processEvents(QEventLoop::AllEvents, 5);
		app.processEvents();
		return e.elapsed() < 60000;
	};

	for (QPushButton *b : w.findChildren<QPushButton *>()) {
		if (b->text().startsWith("With the"))
			with = b;
		if (b->text() == "Stop")
			stop = b;
	}
	w.ask_from_threads(true); /* the node here is plain data, looked at once an asking has ended */
	w.resize(900, 600);
	w.show();
	app.processEvents();
	CHECK(t && find && w.refresh() && tops() == 301, "fixture: three hundred machines and this one");
	CHECK(w.status().contains("100 alarms to look at") && w.status().contains("30 run an older fuzznet than 0.60.")
	              && w.status().contains("49 machines do not answer now."),
	      "the line under the list does not say what is wrong among hundreds");
	CHECK(w.sorts() == QStringList({ "Every machine (301)", "Not answering (49)", "With alarms (100)", "Older fuzznet (30)" }),
	      "the sorts were not offered, each with how many");

	/* THE SAME ROWS, IN PLACE. */
	QTreeWidgetItem *at200 = t->topLevelItem(200);
	t->setCurrentItem(t->topLevelItem(3));
	t->verticalScrollBar()->setValue(t->verticalScrollBar()->maximum());
	const int down = t->verticalScrollBar()->value();
	many_hosts_later = 200;
	CHECK(w.refresh() && t->topLevelItem(200) == at200, "a round that changed when each was heard made the list anew");
	CHECK(w.status().contains("300 machines do not answer now."), "what the round changed was not shown");
	CHECK(down > 0 && t->verticalScrollBar()->value() == down && t->currentItem() == t->topLevelItem(3),
	      "the reader was moved, or the chosen let go of");
	many_hosts_later = 0;
	CHECK(w.refresh() && t->topLevelItem(200) == at200, "fixture: as it was");

	/* A PROGRAM'S COLUMN, a cell a machine: the list not made anew for any. */
	const int col = w.add_column("Disks");
	at200 = t->topLevelItem(200);
	for (int i = 0; i <= 300; i++)
		w.set_state(id(i), col, i == 150 ? FZN_ESTATE_CRITICAL : FZN_ESTATE_OK);
	CHECK(t->topLevelItem(200) == at200 && t->topLevelItem(150)->text(3) == "Critical", "each cell filled made the list anew, or is not shown");
	w.sort_by(col);
	CHECK(w.lines().value(0).startsWith("till-150"), "the worst of the column was not sorted first");
	w.set_state(id(150), col, FZN_ESTATE_OK);
	w.set_state(id(77), col, FZN_ESTATE_CRITICAL);
	CHECK(w.lines().value(0).startsWith("store-077"), "a state that moved left the order it gave before");
	w.sort_by(-1);

	/* AND BY WHAT IS WRONG: its title pressed once has the worst first. */
	QMetaObject::invokeMethod(t->header(), "sectionClicked", Q_ARG(int, 2));
	CHECK(w.lines().value(0).startsWith("store-042") && w.lines().value(0).contains("error"), "the alarms' title pressed did not have the worst first");
	w.sort_by(-1);

	/* ONE FOUND, by its name, its address and what it is. */
	w.find("nas-123");
	CHECK(tops() == 1 && t->topLevelItem(0)->text(0) == "nas-123" && w.status() == "1 of 301 machines shown.",
	      "one was not found by its name");
	w.find("10.1.0.124");
	CHECK(tops() == 1 && t->topLevelItem(0)->text(0) == "nas-123", "one was not found by its address");
	w.find("office 0.58");
	CHECK(tops() == 0 && w.status() == "None of 301 machines shown: none is so.", "none of a kind was not said");
	w.find("sign 0.58");
	CHECK(tops() == 30, "two words typed did not both count");
	w.find(QString());
	w.show_only("older");
	CHECK(tops() == 30 && t->topLevelItem(0)->text(1).contains("an older fuzznet, 0.58"), "those on an older fuzznet were not shown alone");
	w.show_only("silent");
	CHECK(tops() == 49, "those that do not answer were not shown alone");
	w.show_only("alarms");
	CHECK(tops() == 100, "those with alarms were not shown alone");
	fzn_test_shot(&w, "estate_tree_alarms");
	w.show_only(QString());
	fzn_test_shot(&w, "estate_tree_hundreds");

	/* MANY AT ONCE: a group named, then a setting for it. */
	w.show();
	w.find("till-");
	w.choose_several(true);
	CHECK(w.several() && with && !with->isHidden() && !with->isEnabled(), "nothing ticked, and something was offered to do to it");
	/* A PRESS ON THE ROW ticks it, and on its box as well. */
	{
		const QRect row = t->visualItemRect(t->topLevelItem(1));
		const QPoint at(row.left() + row.width() / 3, row.center().y());

		for (int n = 0; n < 2; n++) {
			QMouseEvent down_(QEvent::MouseButtonPress, at, t->viewport()->mapToGlobal(at), Qt::LeftButton, Qt::LeftButton, Qt::NoModifier);
			QMouseEvent up_(QEvent::MouseButtonRelease, at, t->viewport()->mapToGlobal(at), Qt::LeftButton, Qt::NoButton, Qt::NoModifier);

			QApplication::sendEvent(t->viewport(), &down_);
			QApplication::sendEvent(t->viewport(), &up_);
			CHECK(w.ticked().size() == (n ? 0 : 1), "a press on a machine's row did not tick it, or a second take it away");
		}
	}
	w.tick_shown(true);
	CHECK(w.ticked().size() == 60 && w.status().contains("60 machines ticked.") && w.status().contains("This machine"),
	      "All shown did not tick those shown, or ticked this machine");
	CHECK(w.many_actions().contains("Put in a group...") && w.many_actions().contains("Switches itself off when nothing holds it for")
	              && !w.many_actions().contains("Is switched on from afar by"),
	      "what is done to many was not offered, or what is one machine's own was");
	fzn_test_shot(&w, "estate_tree_several");
	w.resize(640, 360); /* and a phone on its side */
	app.processEvents();
	CHECK(t->viewport()->height() > 4 * t->visualItemRect(t->topLevelItem(0)).height(), "on a phone's side no list was left beside the buttons");
	if (getenv("FZN_SHOT_DIR"))
		w.grab().save(QString::fromLocal8Bit(getenv("FZN_SHOT_DIR")) + "/estate_tree_several-side.png");
	w.show();
	CHECK(!w.group_many("Two words", true) && !w.doing_many(), "a name no group has was asked for");
	many_hosts_set[many_key(295) + " group/member"] = "shop";
	CHECK(w.refresh() && w.ticked().size() == 60, "a round took the ticks away");
	/* PUT IN ANOTHER FROM ELSEWHERE since the list was read. */
	many_hosts_set[many_key(290) + " group/member"] = "office";
	CHECK(w.group_many("Tills", true) && w.doing_many() && stop && !stop->isHidden() && !with->isEnabled(), "many were not put in a group");
	CHECK(finished() && many_hosts_set.value(many_key(300) + " group/member") == "tills"
	              && many_hosts_set.value(many_key(295) + " group/member") == "shop tills" && w.status().contains("done on 60 machines"),
	      "the group was not set on each, beside those it was in");
	CHECK(many_hosts_set.value(many_key(290) + " group/member") == "office tills", "a group it was put in since the list was read was taken from it");
	CHECK(w.status().contains("of them do not answer now, and have it once they are back"), "those silent were not said to have it later");
	CHECK(w.sorts().contains("Group tills (60)") && w.many_actions().contains("Take out of tills"), "the group made is not one to show or leave");
	w.choose_several(false);
	w.find(QString());
	w.show_only("group:tills");
	CHECK(tops() == 60, "the group was not shown alone");

	/* REFUSED BY ONE: said, and it alone stays ticked. */
	many_hosts_refuses = 15;
	w.choose_several(true);
	w.tick_shown(true);
	CHECK(w.set_many("host/idle-off", "3600") && finished() && w.status().contains("done on 59 of 60 machines")
	              && w.status().contains("this host may not set it"),
	      "one that refused was not told from the rest");
	CHECK(w.ticked() == QStringList(id(15)) && w.sorts().contains("Not done (1)") && w.asked(id(15)).contains("not done")
	              && w.asked(id(20)).contains("set to 3600"),
	      "the one not done does not stand out from those that are");
	many_hosts_refuses = -1;
	CHECK(w.set_many("host/idle-off", "3600") && finished() && !w.sorts().join(' ').contains("Not done"), "asked again, it was not done");
	CHECK(!w.set_many("two words", "x") && !w.doing_many(), "a setting of no name was asked for");

	/* BY THE MENU, and typed: what is under a hand, and not only what a program calls. */
	w.tick_shown(true);
	fzn_menu_set_exec([](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
		for (QAction *a : menu->actions())
			if (a->text() == "Take out of tills")
				return a;
		return nullptr;
	});
	with->click();
	fzn_menu_set_exec([](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
		for (QAction *a : menu->actions())
			if (a->text() == "Put in a group...")
				return a;
		return nullptr;
	});
	CHECK(w.doing_many() && finished() && many_hosts_set.value(many_key(300) + " group/member").isEmpty() && tops() == 0,
	      "the menu of those ticked did not take them out of their group");
	with->click();
	{
		QLineEdit *typed = nullptr;

		for (QLineEdit *e : w.findChildren<QLineEdit *>())
			if (e != find && !e->isHidden() && e->accessibleName() == "Put in a group")
				typed = e;
		CHECK(typed && !w.doing_many(), "a group's name was not asked for");
		if (typed) {
			typed->setText("tills");
			QMetaObject::invokeMethod(typed, "returnPressed");
			CHECK(w.doing_many() && typed->isHidden() && finished()
			              && many_hosts_set.value(many_key(300) + " group/member") == "tills" && tops() == 60,
			      "the group typed was not what they were put in");
		}
	}
	fzn_menu_set_exec(nullptr);

	/* STOPPED on the way: what is left stays ticked. */
	many_hosts_slow_ms = 50;
	w.tick_shown(true);
	CHECK(w.ticked().size() == 60 && w.keep_up_many(3600), "fixture: many held up");
	CHECK(finished([](const fzn_estate_tree &e) { return e.status().contains(" of 60") && !e.status().contains(" 0 of "); }), "how far it has come was not said");
	w.stop_many();
	CHECK(finished() && w.ticked().size() > 0 && w.ticked().size() < 60 && w.status().contains("it was stopped"),
	      "stopped, those left were asked all the same, or not kept ticked");
	many_hosts_slow_ms = 0;
	w.choose_several(false);
	CHECK(w.ticked().isEmpty() && !w.several() && with && !with->isVisible(), "done with several, the ticks stayed");
	many_hosts_set.clear();
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_estate_tree v(node, nullptr);
	auto *tree = v.findChild<QTreeWidget *>();
	QString told_machine = QStringLiteral("unset");

	v.on_chosen([&](const QString &m, const QString &) { told_machine = m; });
	/* ASKED OFF THE WINDOW'S THREAD (sec 2030): what a built-in asked, waited for, at most 10 s. */
	auto settle = [&](bool asked) {
		QElapsedTimer t;
		t.start();
		while (v.busy() && t.elapsed() < 10000)
			app.processEvents(QEventLoop::AllEvents, 10);
		return asked;
	};
	CHECK(v.refresh(), "the estate was not read");
	const QStringList l = v.lines();
	CHECK(l.size() == 5, "not two machines with three peers under them");
	CHECK(l.value(0).startsWith("desk | this machine"), "this machine not named and said");
	CHECK(l.value(1).startsWith("  desk, this one") && l.value(2).startsWith("  no name, key bbbbbbbb (snurra) | answering"),
	      "two peers of one machine not grouped under it");
	CHECK(l.value(3).startsWith("backup03 | being switched on, kept on until") && l.value(3).contains("may switch itself off after")
	              && l.value(3).endsWith("1 alarm, the worst error"),
	      "a held, silent machine with an idle time and an alarm not said so");
	CHECK(v.status() == QStringLiteral("2 machines, 1 alarm to look at. backup03 does not answer now."),
	      qPrintable("whether all is well is not said: " + v.status()));
	no_alarm = 1;
	CHECK(v.refresh() && v.status() == QStringLiteral("2 machines, nothing is wrong. backup03 does not answer now."),
	      qPrintable("with no alarm: " + v.status()));
	no_alarm = 0;
	CHECK(v.refresh(), "fixture: the alarm again");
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
	CHECK(settle(v.keep_up(3600)) && !strcmp(last_hold, "add hostup fedcba9876543210 kept-up 3600"),
	      "keeping a machine up did not hold its peer");
	CHECK(settle(v.let_go()) && !strcmp(last_hold, "remove hostup fedcba9876543210 kept-up"),
	      "letting it go did not release that hold");
	CHECK(settle(v.turn(true)) && !strcmp(last_hold, "set hostup fedcba9876543210 on") && settle(v.turn(false))
	              && !strcmp(last_hold, "set hostup fedcba9876543210 off")
	              && v.status().startsWith("Not switched off: 2 holds keep it up"),
	      "turning a machine on and off was not asked of the node by its peer's key, or holds not said");

	/* NOTHING SAYS HOW IT IS SWITCHED ON FROM AFAR, sec 2198: it is a person's to do, and that is said. */
	no_wake = 1;
	CHECK(v.refresh() && v.lines().value(3).startsWith("backup03 | needed, and to be switched on by hand"),
	      qPrintable("a machine nothing here can wake is said to be woken: " + v.lines().value(3)));
	CHECK(settle(v.turn(true)) && v.status().startsWith("backup03 does not answer") && v.status().contains("switch it on by hand"),
	      qPrintable("turned on, and that nobody can but by hand was not said: " + v.status()));
	no_wake = 0;
	CHECK(v.refresh() && settle(v.turn(true)) && v.status().startsWith("Turned on: woken"), "one that can be woken is left to a hand");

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
	CHECK(settle(true) && v.settings_read() && v.setting("host/idle-off") == QStringLiteral("1800"),
	      "the machine's idle time was not read from its peer");
	CHECK(v.setting("host/wake") == QStringLiteral("lan aa:bb:cc:dd:ee:ff"), "how it is woken was not read, unescaped");
	CHECK(settle(v.set_setting("host/idle-off", "3600")) && !strcmp(last_hold, "set setting host=" BACKUP " host/idle-off 3600")
	              && v.status() == QStringLiteral("Set on the machine."),
	      "the idle time was not set on the machine's peer");
	CHECK(settle(v.set_setting("raid/scrub", "")) && !strcmp(last_hold, "remove setting host=" BACKUP " raid/scrub"),
	      "a program's setting was not taken away");
	/* CHANGE... IS THE MACHINE's IT WAS OPENED FOR, sec 2025: opened for the
	 * backup, the desk chosen, and Enter set it on the desk. */
	if (tree) {
		std::function<QAction *(QMenu *)> change = [&change](QMenu *menu) -> QAction * {
			for (QAction *a : menu->actions()) {
				if (a->menu())
					if (QAction *in = change(a->menu()))
						return in;
				if (a->text().startsWith(QStringLiteral("Change (now lan")))
					return a;
			}
			return nullptr;
		};
		QTreeWidgetItem *backup = nullptr;
		for (int i = 0; i < tree->topLevelItemCount(); i++)
			if (tree->topLevelItem(i)->data(0, Qt::UserRole).toString() == QStringLiteral(BACKUP_M))
				backup = tree->topLevelItem(i);
		QLineEdit *edit = nullptr;
		fzn_menu_set_exec([&change](QMenu *menu, QWidget *, const QPoint &) -> QAction * { return change(menu); });
		v.show();
		app.processEvents();
		if (backup)
			tree->customContextMenuRequested(tree->visualItemRect(backup).center());
		fzn_menu_set_exec(nullptr);
		for (QLineEdit *e : v.findChildren<QLineEdit *>())
			if (e->isVisible() && e->text().startsWith(QStringLiteral("lan ")))
				edit = e;
		CHECK(backup && edit, "fixture: Change... opened for the backup");
		CHECK(v.status().contains("52:54:00:12:34:56") && edit && edit->placeholderText().contains("network card"),
		      "what is to be typed is not said");
		/* THE CARD'S ADDRESS ALONE, as its label has it, is enough. */
		if (edit) {
			edit->setText(QStringLiteral("52-54-00-12-34-56"));
			Q_EMIT edit->returnPressed();
		}
		CHECK(settle(true) && !strcmp(last_hold, "set setting host=" BACKUP " host/wake lan 52-54-00-12-34-56"),
		      qPrintable(QString("a card's address was not enough: %1").arg(last_hold)));
		/* READ AGAIN once set, and the rows made anew by the answer. */
		QElapsedTimer read;
		read.start();
		while (!v.settings_read() && read.elapsed() < 20000)
			app.processEvents(QEventLoop::AllEvents, 10);
		backup = nullptr;
		for (int i = 0; i < tree->topLevelItemCount(); i++)
			if (tree->topLevelItem(i)->data(0, Qt::UserRole).toString() == QStringLiteral(BACKUP_M))
				backup = tree->topLevelItem(i);
		fzn_menu_set_exec([&change](QMenu *menu, QWidget *, const QPoint &) -> QAction * { return change(menu); });
		if (backup)
			tree->customContextMenuRequested(tree->visualItemRect(backup).center());
		fzn_menu_set_exec(nullptr);
		CHECK(edit && edit->isVisible(), "fixture: Change... opened again");
		v.choose(DESK_M);
		settle(true);
		CHECK(edit && edit->isHidden() && v.status().contains("was not set on backup03"),
		      "Change... opened for the backup stayed open with the desk chosen");
		last_hold[0] = '\0';
		if (edit) {
			edit->setText(QStringLiteral("lan 11:22:33:44:55:66"));
			Q_EMIT edit->returnPressed();
		}
		CHECK(!last_hold[0] && edit && edit->isHidden() && v.status().contains("was not set on backup03"),
		      "Change... opened for the backup followed the choice to the desk and set it there");
		/* AND THE BACKUP GONE in a refresh while it is open: nothing set. */
		v.choose(BACKUP_M);
		settle(true);
		fzn_menu_set_exec([&change](QMenu *menu, QWidget *, const QPoint &) -> QAction * { return change(menu); });
		if (backup)
			tree->customContextMenuRequested(tree->visualItemRect(backup).center());
		fzn_menu_set_exec(nullptr);
		backup_gone = 1;
		CHECK(edit && edit->isVisible() && v.refresh(), "fixture: Change... open for the backup, and it gone");
		last_hold[0] = '\0';
		if (edit)
			Q_EMIT edit->returnPressed();
		CHECK(!last_hold[0] && v.status().contains("no longer listed"), "a setting was set for a machine gone");
		backup_gone = 0;
		(void)v.refresh();
		v.hide();
		v.choose(BACKUP_M);
		settle(true);
	}

	/* THE TREE GONE WHILE A MENU OF ITS STOOD (sec 2182): the machine's own, and
	 * each of the two that ask again. Nothing is done, and the program goes on. */
	for (int which = 0; which < 3; which++) {
		auto *gone = new fzn_estate_tree(node, nullptr);
		auto *rows = gone->findChild<QTreeWidget *>();
		int menus = 0;

		marked_lost = which == 2;
		CHECK(gone->refresh(), "fixture: an estate");
		gone->show();
		app.processEvents();
		QTreeWidgetItem *backup = nullptr;
		for (int i = 0; rows && i < rows->topLevelItemCount(); i++)
			if (rows->topLevelItem(i)->data(0, Qt::UserRole).toString() == QStringLiteral(BACKUP_M))
				backup = rows->topLevelItem(i);
		CHECK(backup, "fixture: the backup in it");
		fzn_menu_set_exec([&](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
			menus++;
			for (QAction *a : menu->actions())
				if (menus == 1
				    && ((which == 1 && a->text().startsWith(QStringLiteral("Lost or stolen")))
				        || (which == 2 && a->text().startsWith(QStringLiteral("It will not turn up")))))
					return a;
			QAction *any = menu->actions().value(0);
			delete gone;
			gone = nullptr;
			return any;
		});
		last_hold[0] = '\0';
		if (backup)
			rows->customContextMenuRequested(rows->visualItemRect(backup).center());
		fzn_menu_set_exec(nullptr);
		CHECK(!gone && menus == (which ? 2 : 1), "the menu, or the one that asks again, was not opened");
		CHECK(!last_hold[0], "the tree closed under its menu, something was done to a machine");
		delete gone;
		marked_lost = 0;
	}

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
				if ((a->text().startsWith(QStringLiteral("Lost or stolen")) && !want.startsWith(QStringLiteral("I no longer")))
				    || a->text() == want)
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
		settle(true);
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
		CHECK(settle(v.take_out()) && !strcmp(last_hold, "revoke machine " BACKUP) && v.status().startsWith("Taken out:"),
		      "a machine that will not turn up is not taken out for every device");
		/* IN CHARGE, two of three needed: the lower k offered beside it, and asked with it. */
		CHECK(!v.lower_offered() && !k_asked[0], "a lower k is offered for a machine nobody put in charge");
		/* IN CHARGE WHEN IT WAS MARKED: listed among the roots no more once marked (fuzzypickles). */
		backup_in_charge = 1;
		CHECK(v.refresh() && !v.lower_offered(), "a lower k is offered for one put in charge only after it was marked");
		want = QStringLiteral("It was found");
		tree->customContextMenuRequested(at);
		settle(true);
		CHECK(!marked_lost && settle(v.mark_lost(0, true)) && marked_lost, "the machine was not found and marked lost again");
		CHECK(v.lower_offered() == 1u, "no lower k is offered beside taking out one in charge when it was marked");
		CHECK(settle(v.take_out(v.lower_offered())) && !strcmp(k_asked, "1") && v.status().contains("asked: it holds once"),
		      "the lower k was not asked beside taking it out, or not said");
		/* IN CHARGE STILL, k wanting one more of those in charge: said so, and who, not "Taken out" (sec 2026). */
		out_waits = 1;
		want = QStringLiteral("It was found");
		tree->customContextMenuRequested(at);
		settle(true);
		CHECK(!marked_lost && settle(v.mark_lost(0, true)) && marked_lost, "the machine was not found and marked lost again");
		CHECK(settle(v.take_out()) && v.status().startsWith("Your vote is in, but backup03 stays in charge until 1 more")
		              && v.status().contains(QLatin1String(SNURRA).left(8)) && !v.status().contains("Taken out"),
		      "a machine voted out and in charge still was said to be taken out, or who is to sign was not named");
		out_waits = 0;
		backup_in_charge = 0;
		want = QStringLiteral("It was found");
		tree->customContextMenuRequested(at);
		settle(true);
		CHECK(!strcmp(last_hold, "remove lost machine " BACKUP) && !v.lines().value(3).contains("lost"),
		      "a machine found is still marked");
		shown.clear();
		tree->customContextMenuRequested(tree->visualItemRect(tree->topLevelItem(0)).center());
		CHECK(shown.contains("Turn on") && !shown.contains("Lost or stolen..."), "this machine is offered to be marked lost");
		v.choose(BACKUP_M);
		last_hold[0] = '\0';
		CHECK(!v.take_out() && !last_hold[0], "one nobody marked lost is taken out");
		/* WHAT IT ALONE HAD, sec 2215. */
		sole_files = 1;
		sole_host = BACKUP;
		v.answer_binary(sole_binary, nullptr);
		CHECK(settle(v.mark_lost(0)) && v.status().contains("It alone had 1 file of your library") && settle(v.mark_found()),
		      "a device was lost, and nothing said what went with it");
		sole_host = "7777777777777777";
		CHECK(settle(v.mark_lost(0)) && !v.status().contains("alone had") && settle(v.mark_found()),
		      "another device's files were said to be lost with this one");
		v.answer_binary(nullptr, nullptr);
		const qint64 before = QDateTime::currentSecsSinceEpoch();
		CHECK(settle(v.mark_lost(3600)) && QString(last_hold).section("since=", 1).toLongLong() >= before - 3601
		              && QString(last_hold).section("since=", 1).toLongLong() <= QDateTime::currentSecsSinceEpoch() - 3599
		              && settle(v.mark_found()),
		      "an hour out of hand is not a time an hour ago");

		/* THE ONLY ONE IN CHARGE, said beforehand (fuzzypickles, the day something goes wrong,
		 * item 4): this machine alone, backup03 offered and put in charge by its key. */
		CHECK(v.refresh() && v.alone_said().startsWith("Only this device is in charge.") && v.alone_said().contains("backup03")
		              && v.alone_offered() == QStringLiteral(BACKUP),
		      "one machine alone in charge, with another there, was not said with whom to put in charge");
		CHECK(!v.alone_said().contains("choose another"), "with one that could be, another was said to be there to choose");
		/* TWO THAT COULD BE: the one chosen is offered, at once. */
		nas_there = 1;
		CHECK(v.refresh() && v.alone_said().contains("Or choose another machine"), "that another could be chosen was not said");
		v.choose(NAS_M);
		CHECK(v.alone_offered() == QStringLiteral(NAS) && v.alone_said().contains("Put nas in charge"),
		      qPrintable("the nas chosen, another was offered: " + v.alone_said()));
		v.choose(BACKUP_M);
		CHECK(v.alone_offered() == QStringLiteral(BACKUP), "backup03 chosen, another was offered");
		/* ONE TAKEN OUT is no machine of theirs: not listed, nor offered to be put in charge. */
		backup_out = 1;
		CHECK(v.refresh() && v.lines().filter("nas").size() && !v.lines().filter("backup03").size() && v.alone_offered() == QStringLiteral(NAS),
		      qPrintable("a machine taken out stood among them: " + v.lines().join(" / ") + " | " + v.alone_said()));
		/* AND ONE MARKED LOST HERE stays, to be found again from its row. */
		marked_lost = 1;
		CHECK(v.refresh() && v.lines().filter("backup03").size() && v.alone_offered() == QStringLiteral(NAS), "one marked lost left the list");
		marked_lost = 0;
		backup_out = 0;
		nas_there = 0;
		CHECK(v.refresh(), "fixture: two machines again");
		v.choose(BACKUP_M);
		last_hold[0] = '\0';
		CHECK(settle(v.put_in_charge()) && !strcmp(last_hold, "add root " BACKUP) && v.status().startsWith("backup03 is in charge too"),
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
		CHECK(settle(v.mark_lost(0)) && v.status().contains("only device in charge") && v.status().contains("restore the backup")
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
		CHECK(settle(v.take_out()) && v.status() == QStringLiteral("Not taken out: this node holds no key that stands as a root. "
		                                                    "It is refused on this device and no other."),
		      "a refused take-out ran the node's words into the window's");
		revoke_refused = 0;
		lost_reply = nullptr;
		only_backup_in_charge = 0;
		CHECK(settle(v.mark_found()) && !marked_lost, "the machine was not found again");
		/* AN OLD ONE, sec 2198: out without being called lost, asked first and on the yes only. */
		want = QStringLiteral("I no longer use it...");
		last_hold[0] = '\0';
		in_menu.clear();
		tree->customContextMenuRequested(at);
		CHECK(!last_hold[0] && in_menu.startsWith("Take backup03 out for all your devices?") && in_menu.contains("what it did stays")
		              && v.status() == QStringLiteral("Not taken out: nothing changed."),
		      qPrintable("taking out an old machine was not asked in its own words: " + in_menu + " / " + v.status()));
		CHECK(!v.take_out(), "a machine in use is taken out by what takes out a lost one");
		CHECK(settle(v.take_out(0, true)) && !strcmp(last_hold, "revoke machine " BACKUP) && v.status().startsWith("Taken out:"),
		      "an old machine is not taken out for every device");
		fzn_menu_set_exec(nullptr);
	}

	/* MADE TO RING, sec 2183: offered on another machine and not on this one; what came of it
	 * stands on its row, in words that are true, and ends the offer to stop. */
	if (tree && tree->topLevelItemCount() > 1) {
		QStringList menu_words;
		fzn_menu_set_exec([&](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
			for (QAction *a : menu->actions()) {
				menu_words << a->text();
				if (a->text() == "Make it ring" || a->text() == "Stop it ringing")
					return a;
			}
			return nullptr;
		});
		tree->setCurrentItem(tree->topLevelItem(0)->child(0) ? tree->topLevelItem(0)->child(0) : tree->topLevelItem(0));
		CHECK(!v.ring(true) && !v.actions().contains("Make it ring"), "this machine was offered to ring itself");
		v.show();
		app.processEvents();
		last_hold[0] = '\0';
		tree->customContextMenuRequested(tree->visualItemRect(tree->topLevelItem(1)).center());
		settle(true);
		CHECK(!strcmp(last_hold, "add ring " BACKUP) && v.status() == "Not reached yet. It is asked again for some minutes."
		              && v.asked(BACKUP_M).startsWith("Make it ring: Not reached"),
		      qPrintable("a machine was not asked to ring by its menu: " + v.status() + " | " + v.asked(BACKUP_M)));
		CHECK(v.rings() && v.actions().contains("Stop it ringing") && !v.actions().contains("Make it ring"),
		      "one asked was not offered to be stopped");
		const auto stands = [&](const char *state) {
			ring_state = state;
			(void)v.read_rings();
			settle(true);
			return v.asked(BACKUP_M);
		};
		CHECK(stands("rings,113,lost,59.3293000,-18.0686000,1700000000").contains("It rings. It was last at 59.32930, -18.06860 on "),
		      "what came of it is not read again, or where it was last not said");
		CHECK(v.status().startsWith("It rings."), "the line under the list did not say it rings");
		CHECK(stands("silent,60,lost,-,-,0").contains("nothing there can sound. Where it was last is not known here."),
		      "a machine that cannot sound was not said to be one");
		tree->customContextMenuRequested(tree->visualItemRect(tree->topLevelItem(1)).center());
		settle(true);
		CHECK(!strcmp(last_hold, "remove ring " BACKUP) && v.status() == "It is told to ring no more.", "it was not told to stop");
		CHECK(stands("ended,599,-,-,-,0").contains("It rings for this one again in some minutes."), "until when it is refused there is unsaid");
		settle(v.ring(true));
		CHECK(v.status().contains("It rings for this one again in some minutes."), "nor said to one that asks again");
		ring_state = "ended,86400,-,-,-,0";
		settle(v.ring(true));
		CHECK(v.status().contains("again within a day."), "a day is not said to be one");
		ring_state = "ended,0,-,-,-,0";
		settle(v.ring(true));
		CHECK(stands("ended,0,-,-,-,0").endsWith("Somebody ended it at the device.") && !v.rings()
		              && v.actions().contains("Make it ring"),
		      "one that ended is still offered to be stopped");
		{
			static const struct {
				const char *state, *words;
			} each[] = { { "shown,100,-,-,-,0", "makes no sound" }, { "over,0,-,-,-,0", "nobody ended it" },
				     { "older,0,-,-,-,0", "Update it first" }, { "busy,0,-,-,-,0", "too often" },
				     { "denied,0,-,-,-,0", "does not let" }, { "unreached,0,-,-,-,0", "asked no more" } };
			for (const auto &one : each) {
				ring_state = one.state;
				settle(v.ring(true));
				CHECK(v.status().contains(one.words), one.state);
			}
		}
		/* REFUSED THERE, by whoever holds it: one in charge has it let this one all the same, and that
		 * is offered while the last answer is a refusal, and not of one that was merely found. */
		for (const char *state : { "denied,0,-,-,-,0", "ended,599,-,-,-,0" }) {
			ring_state = state;
			settle(v.ring(true));
			(void)v.read_rings();
			settle(true);
			CHECK(v.actions().contains("Make it ring all the same") && v.status().contains("it can make it ring all the same"),
			      qPrintable("one that refuses is left at that: " + v.status()));
			fzn_menu_set_exec([&](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
				for (QAction *a : menu->actions())
					if (a->text() == "Make it ring all the same")
						return a;
				return nullptr;
			});
			tree->customContextMenuRequested(tree->visualItemRect(tree->topLevelItem(1)).center());
			CHECK(!v.why_not("Make it ring").isEmpty() && !v.why_not("Make it ring all the same").isEmpty(),
			      "asked while it is being asked, and why it is grey is unsaid");
			ring_state = "rings,100,-,-,-,0";
			settle(true);
			CHECK(!strcmp(last_hold, "add ring " BACKUP " insist") && v.status().startsWith("Not reached yet."),
			      qPrintable(QString("it was not told to let this one: ") + last_hold + " | " + v.status()));
			(void)v.read_rings();
			settle(true);
			CHECK(v.rings() && !v.actions().contains("Make it ring all the same"), "it rings, and that is offered still");
		}
		ring_state = "ended,0,-,-,-,0";
		settle(v.ring(true));
		(void)v.read_rings();
		settle(true);
		CHECK(!v.actions().contains("Make it ring all the same"), "one that was found is offered as if it refused");
		/* ENDED AT THE DEVICE WHILE THE MENU STOOD: "Stop it ringing" asks for no new ring. And
		 * another chosen meanwhile, nothing is done to either. */
		{
			ring_state = "rings,100,-,-,-,0";
			settle(v.ring(true));
			bool other = false;
			fzn_menu_set_exec([&](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
				ring_state = "ended,0,-,-,-,0";
				(void)v.read_rings();
				settle(true);
				if (other)
					v.choose(DESK_M);
				for (QAction *a : menu->actions())
					if (a->text() == (other ? "Make it ring" : "Stop it ringing"))
						return a;
				return nullptr;
			});
			last_hold[0] = '\0';
			tree->customContextMenuRequested(tree->visualItemRect(tree->topLevelItem(1)).center());
			settle(true);
			CHECK(!strcmp(last_hold, "remove ring " BACKUP), qPrintable(QString("\"Stop it ringing\" asked: %1").arg(last_hold)));
			other = true;
			last_hold[0] = '\0';
			tree->customContextMenuRequested(tree->visualItemRect(tree->topLevelItem(1)).center());
			settle(true);
			CHECK(!last_hold[0] && v.status().startsWith("Nothing was done"), "another chosen under the menu, something was done, or not said");
			v.choose(BACKUP_M);
		}
		fzn_menu_set_exec(nullptr);
	}

	/* NO MORE FROM IT, said at the ringing (sec 2194): on its row, and undone from it. */
	if (tree && tree->topLevelItemCount() > 1) {
		const auto row = [&]() { return v.lines().filter("backup03").join('\n'); };

		CHECK(!v.actions().contains("Let it make this device ring again") && !row().contains("not let make"), "a machine refused nothing was let");
		ring_held = " here," BACKUP ",refused,599,-,-,-,0,backup03";
		CHECK(v.reload() && settle(v.busy()) && row().contains("not let make this device ring for a while")
		              && v.actions().contains("Let it make this device ring again"),
		      qPrintable("one ended by hand here is not said to be refused: " + row()));
		ring_held = " here," BACKUP ",barred,0,-,-,-,0,backup03";
		CHECK(v.reload() && settle(v.busy()) && row().contains("not let make this device ring") && !row().contains("a while"),
		      qPrintable("one barred is not said to be: " + row()));
		fzn_menu_set_exec([&](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
			for (QAction *a : menu->actions())
				if (a->text() == "Let it make this device ring again")
					return a;
			return nullptr;
		});
		tree->setCurrentItem(tree->topLevelItem(1));
		last_hold[0] = '\0';
		tree->customContextMenuRequested(tree->visualItemRect(tree->topLevelItem(1)).center());
		settle(true);
		CHECK(!strcmp(last_hold, "set ring allowed " BACKUP) && v.status() == "It may make this device ring again.",
		      qPrintable("it was not let again from its row: " + v.status()));
		CHECK(v.reload() && settle(v.busy()) && !row().contains("not let make") && !v.actions().contains("Let it make this device ring again"),
		      "let again, and still said to be refused");
		fzn_menu_set_exec(nullptr);
	}

	/* WHERE IT IS, sec 2190: offered on the row whose position is held and no other, and opened
	 * in the program's own map. */
	if (tree && tree->topLevelItemCount() > 1) {
		QStringList opened, menu_words;

		CHECK(!v.actions().contains("Show on a map"), "a machine nobody can place was offered on a map");
		backup_placed = 1;
		CHECK(v.reload() && settle(v.busy()), "fixture: the rows read with a position");
		fzn_menu_set_exec([&](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
			for (QAction *a : menu->actions())
				if (a->text() == "Show on a map")
					return a;
			return nullptr;
		});
		v.on_map([&opened](const QString &machine, const QString &peer) { opened << machine << peer; });
		v.choose(DESK_M);
		CHECK(!v.actions().contains("Show on a map") && !v.show_on_map(), "one with no position held was offered on a map");
		tree->customContextMenuRequested(tree->visualItemRect(tree->topLevelItem(1)).center());
		CHECK(opened == QStringList({ BACKUP_M, BACKUP }) && v.actions().contains("Show on a map"),
		      qPrintable("the machine whose position is held did not open the map there: " + opened.join(", ")));
		for (const fzn_estate_row &r : v.rows())
			CHECK(r.keeps_place == (r.peer == BACKUP ? 1 : -1) && (r.placed_s == 1700003000) == (r.peer == BACKUP),
			      "whether a machine keeps its position, or when it was placed, was not read");
		v.on_map(nullptr);
		fzn_menu_set_exec(nullptr);
		backup_placed = 0;
		CHECK(v.reload() && settle(v.busy()), "fixture: placed no more");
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
		settle(true);
		CHECK(opened == 1 && !strcmp(last_hold, "set hostup fedcba9876543210 on"),
		      "a held press did not open the menu on the row pressed");
		/* HEARD LATE (sec 2079), as a finger's press reaches a list from
		 * qtkit 52cc439 on: the hold is counted from the press's making,
		 * and the menu is there before a second, not at 1.1 s. */
		const QPoint seen(tree->viewport()->width() / 2, at.y()); /* the row is wider than the list */
		CHECK(tree->itemAt(seen) == tree->topLevelItem(1) && fzn_test_late_hold(tree, seen, [&opened]() { return opened == 2; }),
		      "a press heard half a second late opened the menu half a second after the hold's time");
		settle(true);
		fzn_menu_set_exec(nullptr);
	}

	/* SEC 1992: WHAT A PROGRAM NEEDS OF THE LIST (diskcfgd, 20261223T1345Z). */
	{
		auto spin = [&](std::function<bool()> until, int ms) {
			QElapsedTimer t;
			t.start();
			while (!until() && t.elapsed() < ms)
				app.processEvents(QEventLoop::AllEvents, 20);
		};
		/* (1) A STATE CELL, drawn in its word and colour, a machine showing its worst peer's,
		 * and sorted by, worst first; "All machines" kept first. */
		const int disks = v.add_column("Disks");
		v.set_state(DESK_M, disks, FZN_ESTATE_OK, "2 arrays");
		v.set_state(BACKUP, disks, FZN_ESTATE_CRITICAL, "a disk failed");
		CHECK(tree && tree->topLevelItem(0)->text(4) == QStringLiteral("OK: 2 arrays")
		              && tree->topLevelItem(1)->text(4) == QStringLiteral("Critical: a disk failed")
		              && tree->topLevelItem(1)->child(0)->text(4) == QStringLiteral("Critical: a disk failed"),
		      "a state was not drawn in its word, or a machine did not show its worst peer's");
		CHECK(tree && tree->topLevelItem(0)->foreground(4).color() != tree->topLevelItem(1)->foreground(4).color()
		              && fzn_contrast(tree->topLevelItem(1)->foreground(4).color(), v.palette().color(QPalette::Base))
		                         >= FZN_CONTRAST_LEAST,
		      "a critical state was not coloured apart from a fine one, readably");
		v.sort_by(disks);
		CHECK(v.lines().value(0).startsWith("backup03 |"), "the worst state did not sort first");
		v.set_state(BACKUP, disks, FZN_ESTATE_UNKNOWN);
		v.set_state(DESK_M, disks, FZN_ESTATE_WARNING, "a scrub is due");
		CHECK(v.lines().value(0).startsWith("desk |") && tree->topLevelItem(1)->text(4) == QStringLiteral("Unknown"),
		      "a warning did not sort above unknown");
		v.set_allow_all(true);
		v.sort_by(-1);
		tree->header()->sectionClicked(4);
		CHECK(v.lines().value(0).startsWith("All machines") && v.lines().value(1).startsWith("desk |"),
		      "pressing a state's title did not sort it worst first, or moved All machines");
		tree->header()->sectionClicked(4);
		CHECK(v.lines().value(0).startsWith("All machines") && v.lines().value(1).startsWith("backup03 |"),
		      "pressing the title again did not sort the other way");
		v.set_allow_all(false);
		v.sort_by(-1);
		CHECK(v.lines().value(0).startsWith("desk |"), "the node's order did not come back");

		/* (2) A PROGRAM'S OWN CHOICE, three ways, the default derived and said, kept by it. */
		QHash<QString, QString> kept;
		bool refuse_write = false;
		fzn_estate_choice watched;
		watched.key = QStringLiteral("watched");
		watched.label = QStringLiteral("Watched");
		watched.derived = [](const QString &, const QList<fzn_estate_row> &peers, QString *why) {
			for (const fzn_estate_row &r : peers)
				if (r.idle_off_s) {
					*why = QStringLiteral("it may switch itself off");
					return false;
				}
			return true;
		};
		watched.read = [&kept](const QString &m) { return kept.value(m); };
		watched.write = [&kept, &refuse_write](const QString &m, const QString &value, QString *why) {
			if (refuse_write) {
				*why = QStringLiteral("its file is read-only");
				return false;
			}
			if (value.isEmpty())
				kept.remove(m);
			else
				kept.insert(m, value);
			return true;
		};
		v.add_choice(watched);
		v.choose(BACKUP_M);
		CHECK(v.choice_words("watched")
		              == QStringList({ "Default (no: it may switch itself off)", "Yes", "No" }),
		      "the default was not derived for the machine and said why");
		CHECK(v.choice("watched").isEmpty() && v.set_choice("watched", "yes") && kept.value(BACKUP_M) == QStringLiteral("yes")
		              && v.choice("watched") == QStringLiteral("yes") && v.status().contains("yes, whatever the default"),
		      "a choice was not kept by the program for the machine");
		CHECK(v.set_choice("watched", "") && !kept.contains(BACKUP_M) && v.status().contains("following the default"),
		      "following the default was not kept as the choice's absence");
		CHECK(!v.set_choice("watched", "maybe") && !kept.contains(BACKUP_M), "a fourth way was kept");
		refuse_write = true;
		CHECK(!v.set_choice("watched", "no") && v.status() == QStringLiteral("Watched not changed on backup03: its file is read-only"),
		      "a choice the program would not keep was not said so, with why");
		refuse_write = false;
		v.choose(QStringLiteral(BACKUP));
		CHECK(v.choice_words("watched").value(0) == QStringLiteral("Default (no: it may switch itself off)"),
		      "a peer chosen did not stand for its machine");
		v.choose(DESK_M);
		CHECK(v.choice_words("watched").value(0) == QStringLiteral("Default (yes)"), "the default was not the machine's own");
		{
			QString offered;
			fzn_menu_set_exec([&](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
				for (QAction *a : menu->actions())
					if (a->menu() && a->text() == QStringLiteral("Settings"))
						for (QAction *b : a->menu()->actions())
							if (b->menu() && b->text() == QStringLiteral("Watched")) {
								for (QAction *c : b->menu()->actions())
									offered += c->text() + (c->isChecked() ? "*" : "") + ";";
								return b->menu()->actions().value(2);
							}
				return nullptr;
			});
			v.show();
			app.processEvents();
			tree->customContextMenuRequested(tree->visualItemRect(tree->topLevelItem(0)).center());
			CHECK(offered == QStringLiteral("Default (yes)*;Yes;No;") && kept.value(DESK_M) == QStringLiteral("no"),
			      "the choice's three ways were not offered under Settings, the standing one ticked, or not kept");
			fzn_menu_set_exec(nullptr);
			kept.clear();
		}

		/* (3) AN ACTION ASKED OFF THE WINDOW'S THREAD, where its program runs: asking..., then
		 * done or refused with why; stopped waiting. */
		std::atomic<int> answer_with{ 0 };
		std::atomic<bool> saw_stop{ false };
		v.add_asked_action(QStringLiteral("snurra"), QStringLiteral("Read it now"),
		                   [&](const QString &m, const QString &, const std::atomic<bool> &stop) {
			                   fzn_estate_answer a;
			                   QElapsedTimer t;
			                   t.start();
			                   while (t.elapsed() < (answer_with == 2 ? 5000 : 300) && !stop)
				                   QThread::msleep(10);
			                   saw_stop = stop.load();
			                   a.done = answer_with == 0;
			                   a.words = answer_with == 0 ? QStringLiteral("3 disks on %1").arg(m)
			                                              : QStringLiteral("the daemon is not running");
			                   return a;
		                   });
		/* SEC 2057 (netcfgd, 20261225T1017Z): each landed answer told once, on the window's
		 * thread, the row no longer asked of -- so that the next is asked from the callback, as
		 * netcfgd's next verb is, and not refused as one still waiting. */
		struct heard {
			QString key, text;
			fzn_estate_answer answer;
			bool on_window, asking;
		};
		QList<heard> told;
		bool ask_next = false, next_asked = false;
		v.on_answered([&](const QString &key, const QString &text, const fzn_estate_answer &a) {
			told.append({ key, text, a, QThread::currentThread() == app.thread(), v.asking() });
			if (ask_next) {
				ask_next = false;
				next_asked = v.ask_action(text);
			}
		});
		v.choose(BACKUP_M);
		CHECK(!v.action_enabled("Read it now") && v.why_not("Read it now") == QStringLiteral("snurra does not run on this machine")
		              && !v.ask_action("Read it now"),
		      "an asked action was offered, or asked, where its program does not run");
		v.choose(DESK_M);
		QElapsedTimer quick;
		quick.start();
		CHECK(v.ask_action("Read it now") && quick.elapsed() < 200 && v.asking()
		              && v.asked(DESK_M) == QStringLiteral("Read it now: asking...")
		              && tree->topLevelItem(0)->text(5) == QStringLiteral("Read it now: asking..."),
		      "an action was not asked off the window's thread, or the row did not say asking");
		CHECK(!v.action_enabled("Read it now") && v.actions().contains("Stop waiting for its answer"),
		      "an action being asked was offered again, or no way to stop waiting");
		spin([&]() { return !v.asking(); }, 5000);
		CHECK(v.asked(DESK_M) == QStringLiteral("Read it now: done: 3 disks on " DESK_M) && v.status() == v.asked(DESK_M),
		      "the answer was not shown in the tree and said");
		CHECK(told.size() == 1 && told.value(0).key == QStringLiteral(DESK_M) && told.value(0).text == QStringLiteral("Read it now")
		              && told.value(0).answer.done && told.value(0).answer.words == QStringLiteral("3 disks on " DESK_M),
		      "a landed answer was not told to the program once, with its row, words and answer");
		CHECK(told.value(0).on_window && !told.value(0).asking,
		      "a landed answer was told off the window's thread, or while its row was still asked of");
		answer_with = 1;
		CHECK(v.ask_action("Read it now"), "an action was not asked again");
		spin([&]() { return !v.asking(); }, 5000);
		CHECK(v.asked(DESK_M) == QStringLiteral("Read it now: refused: the daemon is not running"),
		      "a refusal was not shown with why");
		CHECK(told.size() == 2 && !told.value(1).answer.done && told.value(1).answer.words == QStringLiteral("the daemon is not running"),
		      "a refusal was not told to the program once");
		answer_with = 0;
		ask_next = true;
		CHECK(v.ask_action("Read it now"), "an action was not asked a third time");
		spin([&]() { return told.size() >= 4; }, 5000);
		CHECK(next_asked && told.size() == 4 && told.value(3).answer.done,
		      "the next action asked as an answer was told was refused as one still waiting");
		spin([]() { return false; }, 400);
		CHECK(told.size() == 4, "an answer was told more than once");
		answer_with = 2;
		CHECK(v.ask_action("Read it now"), "a long action was not asked");
		v.stop_asking();
		CHECK(!v.asking() && v.asked(DESK_M).startsWith("Read it now: stopped waiting"), "stopping did not stop waiting");
		spin([&]() { return saw_stop.load(); }, 3000);
		app.processEvents();
		CHECK(saw_stop && v.asked(DESK_M).startsWith("Read it now: stopped waiting"),
		      "the thread was not told to stop, or its late answer was shown");
		spin([]() { return false; }, 400);
		CHECK(told.size() == 4, "a stopped action's late answer was told to the program");
		v.on_answered(nullptr);

		/* (4) TURN OFF GREYED WITH WHY for a person who may not, and refused unasked. */
		v.set_turn_off_why_not([](const QString &m) {
			return m == QStringLiteral(BACKUP_M) ? QStringLiteral("only root turns this machine off") : QString();
		});
		v.choose(BACKUP_M);
		last_hold[0] = '\0';
		CHECK(!v.action_enabled("Turn off") && v.why_not("Turn off") == QStringLiteral("only root turns this machine off")
		              && !v.turn(false) && !last_hold[0] && v.status() == QStringLiteral("Not turned off: only root turns this machine off"),
		      "turning off was offered, or asked, for one who may not");
		{
			QString greyed;
			fzn_menu_set_exec([&](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
				for (QAction *a : menu->actions())
					if (a->text() == QStringLiteral("Turn off") && !a->isEnabled())
						greyed = a->statusTip();
				return nullptr;
			});
			tree->customContextMenuRequested(tree->visualItemRect(tree->topLevelItem(1)).center());
			CHECK(greyed == QStringLiteral("only root turns this machine off"), "Turn off was not greyed in the menu with why");
			fzn_menu_set_exec(nullptr);
		}
		v.choose(DESK_M);
		CHECK(v.action_enabled("Turn off") && v.why_not("Turn off").isEmpty(), "turning off was greyed where it may be done");
		v.set_turn_off_why_not(nullptr);

		/* (5) JOINING IN THE LIST: the key given, let in, and joined, waited for. */
		v.show_join(true);
		spin([&]() { return !v.joining(); }, 5000);
		QLineEdit *key_field = v.findChild<QLineEdit *>(QStringLiteral("estate_join_key"));
		QLineEdit *answer = v.findChild<QLineEdit *>(QStringLiteral("estate_join_answer"));
		QLineEdit *paste = v.findChild<QLineEdit *>(QStringLiteral("estate_join_paste"));
		QPushButton *go = nullptr;
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == QStringLiteral("Let it in"))
				go = b;
		const QString key = QString(QStringLiteral("ab")).repeated(138);
		CHECK(key_field && key_field->text() == key && paste && go && !go->isEnabled(),
		      "the join panel did not show this machine's key, or offered to go on nothing");
		paste->setText(key);
		CHECK(go->isEnabled() && go->text() == QStringLiteral("Let it in"), "a key pasted was not offered to be let in");
		paste->setText("FZN4:TESTCARD 192.0.2.9 4000");
		CHECK(go->isEnabled() && go->text() == QStringLiteral("Join"), "a line pasted was not offered to be joined");
		CHECK(!v.admit("not a key") && v.status().startsWith("Not let in: that is not a machine's key"),
		      "something not a key was let in");
		own_address = 0;
		CHECK(settle(v.admit(key)) && answer && answer->text() == QStringLiteral("FZN4:TESTCARD")
		              && !strncmp(last_hold, "add peer abab", 13)
		              && v.status().contains("says nowhere it is reached"),
		      "a key was not let in, or a card saying nowhere not said so");
		CHECK(settle(v.admit("ok " + key + " 192.0.2.1:4000")) && answer->text() == QStringLiteral("FZN4:TESTCARD") && own_address
		              && v.status().startsWith("Let in. On the new machine"),
		      "this machine's address was not set before letting one in");
		CHECK(answer && !answer->isHidden() && answer->text() == QStringLiteral("FZN4:TESTCARD"),
		      "the line to give back was not shown");
		CHECK(!v.join("FZN4:TESTCARD 192.0.2.9") && !join_asked[0], "a join with half an address was asked");
		quick.restart();
		CHECK(v.join("FZN4:TESTCARD 192.0.2.9 4000") && quick.elapsed() < 500 && v.joining()
		              && v.status().startsWith("Joining: waiting"),
		      "the join was not waited on");
		spin([&]() { return !v.joining(); }, 10000);
		CHECK(!strncmp(join_asked, "add join /", 10) && QString(join_asked).endsWith(" 192.0.2.9 4000")
		              && !strcmp(join_card, "FZN4:TESTCARD"),
		      "the join was not handed to the node with the card staged and where it is reached");
		CHECK(v.status() == QStringLiteral("Joined: this machine and backup03 read each other."),
		      "the join's end was not said once the other machine answered");
		joined = 0;
		CHECK(v.join("FZN4:TESTCARD") && v.joining(), "a join with the card's own place was not begun");
		v.stop_joining();
		CHECK(!v.joining() && v.status().startsWith("Stopped waiting."), "stopping a join did not stop waiting");
		spin([]() { return false; }, 300); /* the stopped thread's join, asked as it began */
		joined = 0;
		own_address = 0;
		join_asked[0] = '\0';
		v.show_join(false);
		v.refresh();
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
		memset(rows[2].acts_as, 0, sizeof rows[2].acts_as); /* in no line */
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

	CHECK(off_window == 0, "a program's own ask, not said safe on threads, was called off the window's thread");

	/* (6) A NODE THAT ANSWERS LATE (netcfgd, 20261225T0100Z): each built-in that asks the node
	 * asks it off the window's thread -- a timer set as it is asked fires on time -- says on the
	 * row that it is asking, can be stopped, and lands on the row asked of though the rows were
	 * made anew and another chosen meanwhile. The menu opens at once, its settings not read then. */
	{
		fzn_estate_tree w(late_node, nullptr);
		auto *tree = w.findChild<QTreeWidget *>();

		w.ask_from_threads(true);
		auto spin = [&](std::function<bool()> until, int ms) {
			QElapsedTimer t;
			t.start();
			while (!until() && t.elapsed() < ms)
				app.processEvents(QEventLoop::AllEvents, 20);
		};
		/* ASKED, AND THE LOOP TURNING while it is: the call back within 300 ms and a 100 ms timer
		 * fired by 400; then waited for until `waiting` says no more, at most 8 s. */
		auto on_time = [&](std::function<bool()> ask, std::function<bool()> waiting,
		                   std::function<void()> meanwhile = nullptr) {
			QTimer tick;
			QElapsedTimer t;
			qint64 fired = -1;

			tick.setSingleShot(true);
			QObject::connect(&tick, &QTimer::timeout, [&]() { fired = t.elapsed(); });
			late_ms = 2000;
			t.start();
			tick.start(100);
			const bool asked = ask();
			const qint64 back = t.elapsed();
			spin([&]() { return fired >= 0; }, 1000);
			if (meanwhile)
				meanwhile();
			spin([&]() { return !waiting(); }, 8000);
			late_ms = 0;
			return asked && back < 300 && fired >= 0 && fired < 400;
		};
		auto asking_on = [&](const char *key) { return [&w, key]() { return w.asked(key).endsWith("asking..."); }; };

		CHECK(w.refresh(), "the estate was not read");
		w.choose(BACKUP_M);
		spin([&]() { return !w.asked(BACKUP_M).endsWith("asking..."); }, 3000);
		last_hold[0] = '\0';
		CHECK(on_time([&]() { return w.keep_up(3600); }, asking_on(BACKUP_M)), "keeping a machine up held the window");
		CHECK(!strcmp(last_hold, "add hostup fedcba9876543210 kept-up 3600") && w.asked(BACKUP_M).contains("Held up for")
		              && w.status().startsWith("Held up for"),
		      "a machine kept up late did not say so on its row");
		/* THE ROWS MADE ANEW AND ANOTHER CHOSEN while it is asked: the answer lands on the one asked. */
		CHECK(on_time([&]() { return w.let_go(); }, asking_on(BACKUP_M),
		              [&]() {
			              CHECK(w.asked(BACKUP_M).endsWith("asking...") && tree
			                            && tree->topLevelItem(1)->text(tree->columnCount() - 1).endsWith("asking..."),
			                    "the row asked of did not say it was asking");
			              w.refresh();
			              w.choose(DESK_M);
		              }),
		      "letting a machine go held the window");
		CHECK(!strcmp(last_hold, "remove hostup fedcba9876543210 kept-up") && w.asked(BACKUP_M).contains("Let go")
		              && !w.asked(DESK_M).contains("Let go"),
		      "an answer did not land on the row asked of once the rows were made anew");
		w.choose(BACKUP_M);
		CHECK(on_time([&]() { return w.turn(true); }, asking_on(BACKUP_M)) && !strcmp(last_hold, "set hostup fedcba9876543210 on"),
		      "turning a machine on held the window");
		CHECK(on_time([&]() { return w.set_setting("host/idle-off", "600"); }, asking_on(BACKUP_M))
		              && !strcmp(last_hold, "set setting host=" BACKUP " host/idle-off 600"),
		      "setting a machine held the window");
		CHECK(on_time([&]() { return w.mark_lost(0); }, asking_on(BACKUP_M)) && !strncmp(last_hold, "add lost machine " BACKUP, 81)
		              && on_time([&]() { return w.mark_found(); }, asking_on(BACKUP_M))
		              && !strcmp(last_hold, "remove lost machine " BACKUP),
		      "marking a machine lost or found held the window");
		CHECK(w.alone_offered() == QStringLiteral(BACKUP)
		              && on_time([&]() { return w.put_in_charge(); }, asking_on(BACKUP))
		              && !strcmp(last_hold, "add root " BACKUP),
		      "putting a device in charge held the window");
		/* SEC 2057: A BUILT-IN'S ANSWER TOLD once, on the window's thread; and the rows the tree
		 * holds, read again by the built-in itself, are those it shows -- a program's own copy
		 * would still have backup03. */
		int built_told = 0;
		bool built_on_window = true, built_asking = false;
		QString built_key, built_text;
		w.on_answered([&](const QString &key, const QString &text, const fzn_estate_answer &) {
			built_told++;
			built_on_window = built_on_window && QThread::currentThread() == app.thread();
			built_asking = built_asking || w.asking();
			built_key = key;
			built_text = text;
		});
		auto peer_lines = [&]() {
			int n = 0;
			for (const QString &line : w.lines())
				n += line.startsWith(QStringLiteral("  "));
			return n;
		};
		w.choose(DESK_M);
		backup_gone = 1;
		CHECK(on_time([&]() { return w.keep_up(3600); }, asking_on(DESK_M)) && built_told == 1 && built_on_window
		              && !built_asking && built_key == QStringLiteral(DESK_M) && built_text == QStringLiteral("Keep it up for an hour"),
		      "a built-in's answer was not told once, on the window's thread, its row no longer asked of");
		CHECK(w.rows().size() == 2 && w.peers_of(BACKUP_M).isEmpty() && w.peers_of(DESK_M).size() == 2
		              && peer_lines() == 2 && !w.lines().join("\n").contains("backup03"),
		      "the rows the tree holds are not those a built-in read again and shows");
		backup_gone = 0;
		CHECK(on_time([&]() { return w.let_go(); }, asking_on(DESK_M)) && built_told == 2, "a second built-in's answer was not told");
		CHECK(w.rows().size() == 3 && w.peers_of(BACKUP_M).size() == 1 && w.peers_of(BACKUP_M).value(0).name == QStringLiteral("backup03")
		              && peer_lines() == 3 && w.lines().join("\n").contains("backup03"),
		      "the rows the tree holds did not follow its own read back");
		w.choose(BACKUP_M);
		/* STOPPED: the row says so at once, and the late answer is not shown. */
		late_ms = 2000;
		CHECK(w.keep_up(3600) && w.asking(), "a machine was not kept up late");
		w.stop_asking();
		CHECK(!w.asking() && w.asked(BACKUP_M).contains("stopped waiting"), "stopping a built-in did not stop waiting");
		spin([]() { return false; }, 2500);
		CHECK(w.asked(BACKUP_M).contains("stopped waiting") && !w.status().startsWith("Held up"),
		      "a built-in's answer was shown after it was stopped");
		CHECK(built_told == 2, "a stopped built-in's late answer was told to the program");
		w.on_answered(nullptr);
		late_ms = 0;
		/* THE MENU AT ONCE, though reading the machine's settings waits on its peers: on a list
		 * that has read none yet, they are said to be being read. */
		{
			fzn_estate_tree fresh(late_node, nullptr);
			auto *rows = fresh.findChild<QTreeWidget *>();

			fresh.ask_from_threads(true);
			qint64 opened = -1;
			QElapsedTimer t;
			QString reading;
			fzn_menu_set_exec([&](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
				opened = t.elapsed();
				for (QAction *a : menu->actions())
					if (a->menu() && a->text() == QStringLiteral("Settings"))
						reading = a->menu()->actions().value(0)->text();
				return nullptr;
			});
			CHECK(fresh.refresh(), "the estate was not read again");
			fresh.show();
			app.processEvents();
			late_ms = 2000;
			late_settings = true;
			fresh.choose(BACKUP_M);
			t.start();
			rows->customContextMenuRequested(rows->visualItemRect(rows->topLevelItem(1)).center());
			CHECK(opened >= 0 && opened < 300 && reading == QStringLiteral("Reading its settings..."),
			      "the machine menu waited on reading its settings, or did not say they are being read");
			fzn_menu_set_exec(nullptr);
			spin([&]() { return !fresh.busy(); }, 9000);
			CHECK(fresh.settings_read() && fresh.setting("host/idle-off") == QStringLiteral("1800"),
			      "the machine's settings read late did not land");
			late_settings = false;
			late_ms = 0;
			fresh.hide();
		}
		/* JOINING: the key read, a key let in, a card joined, each off the window's thread. */
		QLineEdit *key_field = w.findChild<QLineEdit *>(QStringLiteral("estate_join_key"));
		QLineEdit *answer = w.findChild<QLineEdit *>(QStringLiteral("estate_join_answer"));
		CHECK(on_time([&]() { w.show_join(true); return true; }, [&]() { return key_field->text().isEmpty(); })
		              && key_field->text() == QString(QStringLiteral("ab")).repeated(138),
		      "reading this machine's key to give held the window");
		own_address = 1;
		CHECK(on_time([&]() { (void)w.admit(key_field->text()); return true; }, [&]() { return answer->text().isEmpty(); })
		              && answer->text() == QStringLiteral("FZN4:TESTCARD"),
		      "letting a key in held the window");
		joined = 0;
		join_asked[0] = '\0';
		CHECK(on_time([&]() { return w.join("FZN4:TESTCARD 192.0.2.9 4000"); }, [&]() { return w.joining(); },
		              [&]() { CHECK(w.joining() && w.status().startsWith("Joining"), "a late join was not said to be waited for"); })
		              && !strncmp(join_asked, "add join /", 10) && w.status().startsWith("Joined: this machine and backup03"),
		      "joining held the window");
		joined = 0;
		late_ms = 2000;
		CHECK(w.join("FZN4:TESTCARD") && w.joining(), "a late join was not begun");
		w.stop_joining();
		CHECK(!w.joining() && w.status().startsWith("Stopped waiting."), "stopping a late join did not stop waiting");
		spin([]() { return false; }, 2500);
		late_ms = 0;
		CHECK(w.status().startsWith("Stopped waiting."), "a stopped join's late answer was shown");
		joined = 0;
		own_address = 0;
		join_asked[0] = '\0';
		w.show_join(false);
		CHECK(off_window > 0, "an ask said safe on threads was never called from one");
	}
	/* A MACHINE FOLDED STAYS SO, and a list scrolled stays there, over the answers of a round
	 * (netcfgd): each made the list anew, every machine open and the list at its top. */
	{
		fzn_estate_tree w(node, nullptr);
		auto *t = w.findChild<QTreeWidget *>();
		const auto named = [&](const char *name) -> QTreeWidgetItem * {
			for (int i = 0; t && i < t->topLevelItemCount(); i++)
				if (t->topLevelItem(i)->text(0).contains(QLatin1String(name)))
					return t->topLevelItem(i);
			return nullptr;
		};

		w.resize(400, 300);
		w.show();
		CHECK(w.refresh() && t && named("backup03") && t->topLevelItemCount() >= 2 && named("backup03")->isExpanded(),
		      "fixture: two machines, opened");
		if (named("backup03")) {
			named("backup03")->setExpanded(false);
			t->setCurrentItem(named("backup03"));
		}
		no_alarm = !no_alarm;
		CHECK(w.refresh() && named("backup03") && !named("backup03")->isExpanded(), "a machine folded was opened by a refresh");
		CHECK(t && t->currentItem() == named("backup03"), "the machine chosen was let go of by a refresh");
		int open = 0;
		for (int i = 0; t && i < t->topLevelItemCount(); i++)
			open += t->topLevelItem(i)->isExpanded();
		CHECK(t && open == t->topLevelItemCount() - 1, "one machine folded has folded others");
		no_alarm = !no_alarm;
		/* AND WHERE ANOTHER MACHINE CAME, which makes the list anew (sec 2355). */
		nas_there = 1;
		CHECK(w.refresh() && open < t->topLevelItemCount() && named("backup03") && !named("backup03")->isExpanded(),
		      "a machine folded was opened by another's coming");
		nas_there = 0;
		CHECK(w.refresh(), "fixture: two again");
		t->setCurrentItem(nullptr);
		t->setFixedHeight(t->header()->height() + 2 * t->visualItemRect(t->topLevelItem(0)).height());
		app.processEvents();
		t->verticalScrollBar()->setValue(t->verticalScrollBar()->maximum());
		const int at = t->verticalScrollBar()->value();
		CHECK(at > 0 && w.refresh() && t->verticalScrollBar()->value() == at, "a refresh put a list scrolled back at its top");
	}
	hundreds(app);
	if (failures) {
		fprintf(stderr, "estate_tree_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("estate_tree_test: all %d checks passed\n", checks);
	return 0;
}
