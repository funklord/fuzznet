/*
 * governance_view_test -- the estate's governance on a widget, against a
 * node of the test's own that answers each verb in the node's own shape, as
 * `node/admin.c` and `node/daemon.c` answer them. The verbs themselves are
 * `admin_test`'s and the live scripts'; this holds the widget to reading
 * them, acting on the full key a row stands for, asking before a vote, and
 * saying a refusal and a silence in different words. sec 1023.
 */

#include "../governance_view.h"
#include "shot.h"

#include <QLabel>
#include <QAbstractSpinBox>
#include <QApplication>
#include <QComboBox>
#include <QLineEdit>
#include <QListWidget>
#include <QTabWidget>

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
			fprintf(stderr, "  FAIL governance_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                               \
	} while (0)

static const char ROOT_A[] = "aa00000000000000000000000000000000000000000000000000000000000001";
static const char ROOT_B[] = "bb00000000000000000000000000000000000000000000000000000000000002";
static const char DEV_X[] = "cc00000000000000000000000000000000000000000000000000000000000003";
static const char DEV_Y[] = "dd00000000000000000000000000000000000000000000000000000000000004";
static const char NEW_X[] = "ee00000000000000000000000000000000000000000000000000000000000005";
static const char HERE[] = "ff00000000000000000000000000000000000000000000000000000000000006";

/* THE TEST'S NODE: what it holds, what it was asked, and whether it answers. */
static struct {
	int silent;
	int k;
	int b_is_root;
	int b_waits;     /* removing B signed here, k wanting one more, sec 2026 */
	int y_in_charge; /* the tablet in charge too, sec 1980 */
	int b_spare;     /* B the spare on paper, no device's */
	int x_votes;
	int shared_machine;
	int staged_left;
	int confirmed; /* every re-key confirmed, sec 2199 */
	int no_phone; /* the phone gone from this user's hosts, sec 2025 */
	QStringList asked;
} node;

static size_t say(char *reply, size_t cap, const QString &line)
{
	QByteArray b = (line + QLatin1Char('\n')).toUtf8();

	if ((size_t)b.size() >= cap)
		return 0;
	memcpy(reply, b.constData(), (size_t)b.size());
	return (size_t)b.size();
}

static QString in_force = QStringLiteral("userd");

static size_t node_ask(void *ctx, const char *line_c, char *reply, size_t cap)
{
	QString line = QString::fromUtf8(line_c);

	(void)ctx;
	node.asked << line;
	if (node.silent)
		return 0;
	if (line == QLatin1String("list root"))
		return say(reply, cap,
		           QStringLiteral("ok %1 %2 %3,acting%4%5")
		                   .arg(node.k)
		                   .arg(1 + node.b_is_root + node.y_in_charge)
		                   .arg(QLatin1String(ROOT_A))
		                   .arg(node.b_is_root ? QStringLiteral(" ") + QLatin1String(ROOT_B)
		                                       : QString())
		                   .arg(node.y_in_charge ? QStringLiteral(" ") + QLatin1String(DEV_Y) : QString()));
	if (line == QLatin1String("list spare"))
		return say(reply, cap,
		           node.b_spare ? QStringLiteral("ok 1 %1,1767000000").arg(QLatin1String(ROOT_B))
		                        : QStringLiteral("ok 0"));
	if (line == QLatin1String("list vote")) {
		QString out = QStringLiteral("ok %1 %2").arg(node.k).arg(node.x_votes + 2);
		int i;

		for (i = 0; i < node.x_votes; i++)
			out += QStringLiteral(" %1,%2,standing")
			               .arg(QLatin1String(DEV_X), QLatin1String(i ? ROOT_B : ROOT_A));
		out += QStringLiteral(" %1,%2,withdrawn").arg(QLatin1String(DEV_X), QLatin1String(DEV_Y));
		out += QStringLiteral(" %1,%2,standing").arg(QLatin1String(DEV_Y), QLatin1String(ROOT_B));
		return say(reply, cap, out);
	}
	/* THREE RE-KEYS, TWO TO A PAGE, as `list succession FROM` pages. */
	if (line.startsWith(QLatin1String("list succession "))) {
		int from = line.mid(16).toInt();
		QString out = QStringLiteral("ok 3 %1").arg(from);
		int i;

		for (i = from; i < 3 && i < from + 2; i++)
			out += QStringLiteral(" %1>%2,%3")
			               .arg(QLatin1String(i == 0 ? DEV_X : DEV_Y), QLatin1String(NEW_X),
			                    QLatin1String(i == 2 || node.confirmed ? "counting" : "waiting"));
		return say(reply, cap, out);
	}
	if (line == QLatin1String("list staged"))
		return say(reply, cap,
		           node.staged_left
		                   ? QStringLiteral("ok 1 0123456789abcdef0123456789abcdef,1767000000,"
		                                    "relay/enabled")
		                   : QStringLiteral("ok 0"));
	/* THE VOTES ON A SETTING, two pages: A's older vote for `off` superseded by
	 * its newer for `on`, and B's for `on`. */
	if (line == QLatin1String("list record under vote/ 0"))
		return say(reply, cap,
		           QStringLiteral("ok 0 2 1 %1,vote/aa00000000000000/relay/enabled,2,off"
		                          " %2,vote/aa00000000000000/relay/enabled,4,on")
		                   .arg(QLatin1String(ROOT_A), QLatin1String(ROOT_B)));
	if (line == QLatin1String("list record under vote/ 2"))
		return say(reply, cap,
		           QStringLiteral("ok 2 1 0 %1,vote/aa00000000000000/relay/enabled,5,on")
		                   .arg(QLatin1String(ROOT_A)));
	if (line.startsWith(QLatin1String("add vote setting ")))
		return say(reply, cap, QStringLiteral("ok"));
	if (line == QLatin1String("get preset"))
		return say(reply, cap, QStringLiteral("ok ") + in_force);
	if (line == QLatin1String("list preset choices"))
		return say(reply, cap, QStringLiteral("ok 2 userd vault"));
	if (line.startsWith(QLatin1String("set quorum ")))
		return say(reply, cap, QStringLiteral("error the estate's k is a root's to set"));
	if (line == QStringLiteral("add root ") + QLatin1String(ROOT_B)) {
		node.b_is_root = 1;
		return say(reply, cap, QStringLiteral("ok"));
	}
	if (line == QStringLiteral("remove root ") + QLatin1String(ROOT_B) && node.b_waits)
		return say(reply, cap, QStringLiteral("ok %1 waiting 1").arg(QLatin1String(ROOT_B)));
	if (line == QStringLiteral("remove root ") + QLatin1String(ROOT_B)) {
		node.b_is_root = 0;
		return say(reply, cap, QStringLiteral("ok"));
	}
	/* THIS HOST'S VOTE WITHDRAWN, sec 1502. */
	if (line == QStringLiteral("remove revocation ") + QLatin1String(DEV_X)) {
		node.x_votes--;
		return say(reply, cap, QStringLiteral("ok"));
	}
	/* A PHONE WITH TWO PROGRAMS ON IT, sec 1758. */
	if (line == QLatin1String("list machine"))
		return node.shared_machine
		               ? say(reply, cap, QStringLiteral("ok 3 0123456789abcdef,%1 0123456789abcdef,%2 "
		                                                "fedcba9876543210,%3")
		                                         .arg(QLatin1String(DEV_X), QLatin1String(DEV_Y), QLatin1String(ROOT_B)))
		               : say(reply, cap, QStringLiteral("ok 0"));
	if (line.startsWith(QLatin1String("revoke machine ")))
		return say(reply, cap, node.shared_machine == 2 ? QStringLiteral("ok 1 1")
		                       : line.endsWith(QLatin1String(ROOT_B)) ? QStringLiteral("ok 1 0")
		                                                              : QStringLiteral("ok 2 0"));
	if (line == QStringLiteral("revoke peer ") + QLatin1String(DEV_X)) {
		node.x_votes++;
		return say(reply, cap, QStringLiteral("ok %1 keeping nothing").arg(QLatin1String(DEV_X)));
	}
	if (line == QStringLiteral("add confirm 0123456789abcdef0123456789abcdef")) {
		node.staged_left = 0;
		return say(reply, cap, QStringLiteral("ok"));
	}
	/* THIS HOST AND ITS SIBLINGS, for a device replaced (sec 1716), in
	 * the shapes the hosts view's test answers them in. */
	if (line == QLatin1String("get identity"))
		return say(reply, cap, QStringLiteral("ok %1 %2").arg(QLatin1String(HERE), QLatin1String(ROOT_A)));
	if (line == QLatin1String("get setting host host/name"))
		return say(reply, cap, QStringLiteral("ok host desk"));
	if (line == QLatin1String("list capability"))
		return say(reply, cap, QStringLiteral("ok 0"));
	if (line == QLatin1String("get message owed"))
		return say(reply, cap, QStringLiteral("ok 0 0 0"));
	if (line == QLatin1String("get node"))
		return say(reply, cap, QStringLiteral("ok udp 4000 started 1"));
	if (line == QLatin1String("list sibling 0") && node.no_phone)
		return say(reply, cap, QStringLiteral("ok 1 0 %1,-,unpaired,-,tablet").arg(QLatin1String(DEV_Y)));
	if (line == QLatin1String("list sibling 0"))
		return say(reply, cap,
		           QStringLiteral("ok 2 0 %1,192.0.2.4:4000,%2,9,phone %3,-,unpaired,-,tablet")
		                   .arg(QLatin1String(DEV_X), QLatin1String(ROOT_A), QLatin1String(DEV_Y)));
	if (line.startsWith(QLatin1String("add succession ")) || line.startsWith(QLatin1String("set preset ")))
		return say(reply, cap, QStringLiteral("ok"));
	return say(reply, cap, QStringLiteral("malformed what was that"));
}

static int asked_count(const QString &line)
{
	return node.asked.count(line);
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);

	node.k = 2;
	node.x_votes = 1;
	node.staged_left = 1;

	fzn_governance_view view(node_ask, nullptr);

	/* ---- A FOLDING PHONE'S COVER SCREEN, sec 1041: 320 px. The roots' row of
	 * four made the view 370 here, and 380 in fuzzypickles' Estate page; 210 since. */
	CHECK(view.minimumSizeHint().width() <= 320,
	      "the view is wider than a 320 px cover screen");
	/* AND A FINGER'S SIZES THERE, as a phone has them: the number's minus and plus
	 * are 48 px each (sec 2187). */
	{
		const fzn_test_touch touch;
		fzn_governance_view finger([](void *, const char *, char *, size_t) -> size_t { return 0; }, nullptr);
		CHECK(finger.minimumSizeHint().width() <= 320, "at a finger's size the view is wider than a 320 px screen");
	}

	/* ---- EVERY INPUT NAMED for a screen reader, sec 1044: a placeholder or a
	 * prefix is not a name, and fuzzypickles' check found the key and k unnamed. */
	{
		QStringList unnamed;

		for (QWidget *c : view.findChildren<QWidget *>())
			/* A spin box's own editor is its spin box, which is named. */
			if (!qobject_cast<QAbstractSpinBox *>(c->parentWidget())
			    && (qobject_cast<QLineEdit *>(c) || qobject_cast<QAbstractSpinBox *>(c)
			         || qobject_cast<QComboBox *>(c) || qobject_cast<QListWidget *>(c))
			    && c->accessibleName().isEmpty())
				unnamed << QString::fromLatin1(c->metaObject()->className());
		CHECK(unnamed.isEmpty(), "an input, list or chooser has no accessible name");
		if (!unnamed.isEmpty())
			fprintf(stderr, "  unnamed: %s\n", unnamed.join(QStringLiteral(", ")).toUtf8().constData());
	}

	/* ---- EVERY PART READ. */
	CHECK(view.k() == 2, "k was not read from list root");
	/* IN A PERSON'S WORDS, sec 1805: no "k". */
	CHECK(view.roots_status() == QLatin1String("1 root; 2 votes to revoke a device."),
	      "the roots and the votes needed were not said in words");
	CHECK(view.rows(view.roots_list()).size() == 1
	              && view.rows(view.roots_list())[0].contains(QLatin1String("this host acts as it")),
	      "the one root was not listed as the one this host acts as");
	CHECK(view.rows(view.votes_list()).size() == 2,
	      "the votes were not one row per key voted against");
	CHECK(view.rows(view.votes_list())[0].contains(QLatin1String("1 of 2, 1 withdrawn")),
	      "a key's row did not count its standing votes against k, the withdrawn apart");
	CHECK(view.rows(view.successions_list()).size() == 3 && asked_count(QStringLiteral(
	                                                                 "list succession 2")) == 1,
	      "the successions were not read across both pages");
	/* A DEVICE BY ITS NAME, ITS STATE IN WORDS (sec 1723): the votes and
	 * re-keys say "phone", not its key; a key no device goes by, by its
	 * first hex; the node's `waiting` and `counting` said. */
	CHECK(view.rows(view.votes_list()).value(0).startsWith(QLatin1String("phone  "))
	              && view.rows(view.votes_list()).value(1).startsWith(QLatin1String("tablet  "))
	              && view.rows(view.successions_list()).value(0)
	                         == QLatin1String("phone -> ee00000000000000...  waiting for confirmations")
	              && view.rows(view.successions_list()).value(2)
	                         == QLatin1String("tablet -> ee00000000000000...  in effect"),
	      "a device was said by its key where its name is known, or a re-key's state as the node's word");
	if (failures)
		for (const QString &r : view.rows(view.votes_list()) + view.rows(view.successions_list()))
			fprintf(stderr, "    %s\n", r.toUtf8().constData());
	CHECK(view.rows(view.staged_list()).size() == 1
	              && view.rows(view.staged_list())[0].contains(QLatin1String("relay/enabled")),
	      "the staged change was not listed by its key");
	CHECK(view.preset() == QLatin1String("userd")
	              && view.preset_choices() == QStringList({ QStringLiteral("userd"),
	                                                        QStringLiteral("vault") }),
	      "the profile in force and the choices were not shown");
	CHECK(kept_row(&view, "Votes against a key", 1, [&]() {
		      view.refresh();
		      return true;
	      }),
	      "a chosen vote was dropped by a refresh");

	/* ---- A SETTING'S VOTES, each voter's newest, across both pages: one value,
	 * two voters, and joined with what the listing showed. sec 1029. */
	CHECK(view.rows(view.setting_votes_list()).size() == 1
	              && view.rows(view.setting_votes_list())[0].contains(
	                         QLatin1String("relay/enabled = on"))
	              && view.rows(view.setting_votes_list())[0].contains(QLatin1String("2 of 2")),
	      "a setting's votes were not the voters' newest, counted against k");
	view.select(view.setting_votes_list(), 0);
	CHECK(view.vote_setting()
	              && asked_count(QStringLiteral("add vote setting aa00000000000000 relay/enabled on"))
	                         == 1,
	      "joining a setting's vote did not name its host, key and value");

	/* ---- WHAT WAITS IS COUNTED IN THE TAB'S TITLE. */
	CHECK(view.tab_titles().size() == 5 && view.tab_titles()[1] == QLatin1String("Votes (3)")
	              && view.tab_titles()[3] == QLatin1String("Staged (1)"),
	      "a tab's title did not carry what waits in it");

	/* ---- A ROOT ADDED BY KEY, AND REMOVED BY ITS ROW: the full key. */
	view.set_key(QLatin1String(ROOT_B));
	CHECK(view.add_root() && view.rows(view.roots_list()).size() == 2,
	      "a root added was not listed after");
	/* SIGNED HERE AND A ROOT STILL, k wanting one more: said so, and not "a root no more" (sec 2026). */
	node.b_waits = 1;
	view.select(view.roots_list(), 1);
	CHECK(view.remove_root() && view.roots_status().startsWith(QLatin1String("Your vote is in, but "))
	              && view.roots_status().contains(QLatin1String("until 1 more"))
	              && !view.roots_status().contains(QLatin1String("no more")) && view.rows(view.roots_list()).size() == 2,
	      "a root signed out here and standing still was said to be a root no more");
	node.b_waits = 0;
	/* A KEY TYPED, AND THEN A ROW CHOSEN, sec 2199: the row is meant, at the looks
	 * after too; and a key typed after that, the key. */
	view.set_key(QLatin1String(ROOT_A));
	view.select(view.roots_list(), 0);
	view.select(view.roots_list(), 1);
	CHECK(view.refresh() || true, "fixture: read again");
	CHECK(view.remove_root() && asked_count(QStringLiteral("remove root ") + QLatin1String(ROOT_B)) == 2,
	      "removing a selected root did not name its full key");

	/* ---- A REFUSAL IN THE NODE'S WORDS. */
	CHECK(!view.set_k(3) && view.roots_status().contains(QLatin1String("a root's to set")),
	      "a refused k was not said in the node's words");

	/* ---- A VOTE IS ASKED FIRST, and only the second step sends it. */
	view.select(view.votes_list(), 0);
	view.ask_vote();
	CHECK(view.vote_asked() && asked_count(QStringLiteral("revoke peer ") + QLatin1String(DEV_X)) == 0,
	      "asking about a vote sent it, or showed no question");
	view.cancel_vote();
	CHECK(!view.vote_asked() && !view.vote(), "a cancelled vote was sent");
	view.select(view.votes_list(), 0);
	view.ask_vote();
	CHECK(view.vote() && asked_count(QStringLiteral("revoke peer ") + QLatin1String(DEV_X)) == 1
	              && view.rows(view.votes_list())[0].contains(QLatin1String("2 of 2")),
	      "the vote was not sent against the row's full key, or not counted after");
	/* ---- A LOST PHONE IS EVERY PROGRAM ON IT, sec 1758, and a root's standing
	 * goes with its vote. */
	{
		const auto question = [&view]() {
			QString all;
			for (QLabel *l : view.findChildren<QLabel *>())
				if (l->text().startsWith(QLatin1String("Vote to revoke")))
					all += l->text();
			return all;
		};
		const int alone = asked_count(QStringLiteral("revoke peer ") + QLatin1String(DEV_X));

		node.shared_machine = 1;
		view.select(view.votes_list(), 0);
		view.ask_vote();
		CHECK(question().contains(QLatin1String("and the other program on the same device")),
		      "voting out one program of a phone's did not say the other goes too");
		CHECK(view.vote() && asked_count(QStringLiteral("revoke machine ") + QLatin1String(DEV_X)) == 1
		              && asked_count(QStringLiteral("revoke peer ") + QLatin1String(DEV_X)) == alone
		              && view.votes_status().contains(QLatin1String("every other program on that device")),
		      "a phone's programs were not voted out together");
		node.shared_machine = 2;
		view.select(view.votes_list(), 0);
		view.ask_vote();
		CHECK(view.vote() && view.votes_status().contains(QLatin1String("vote again")),
		      "a program left standing on a lost phone was not said");
		node.shared_machine = 0;
		const int was_root = node.b_is_root;

		node.b_is_root = 1;
		CHECK(view.refresh(), "fixture: B a root again");
		view.set_key(QLatin1String(ROOT_B));
		view.ask_vote();
		CHECK(question().contains(QLatin1String("end its standing as a root"))
		              && asked_count(QStringLiteral("revoke machine ") + QLatin1String(ROOT_B)) == 0
		              && view.vote() && asked_count(QStringLiteral("revoke machine ") + QLatin1String(ROOT_B)) == 1,
		      "a root voted against kept its standing, or was not asked about first");
		node.b_is_root = was_root;
		view.set_key(QString());
	}
	/* ---- WITHDRAWN, ASKED FIRST (sec 1502): the grant honoured again. */
	view.select(view.votes_list(), 0);
	view.ask_withdraw();
	CHECK(view.vote_asked() && asked_count(QStringLiteral("remove revocation ") + QLatin1String(DEV_X)) == 0,
	      "asking to withdraw the vote sent it, or showed no question");
	CHECK(view.withdraw() && asked_count(QStringLiteral("remove revocation ") + QLatin1String(DEV_X)) == 1
	              && view.rows(view.votes_list())[0].contains(QLatin1String("1 of 2"))
	              && view.votes_status().contains(QLatin1String("withdrawn")),
	      "this host's vote was not withdrawn from the row's key, or not counted after");

	/* ---- THE RE-KEY CHOSEN, by its key and not its words, which change as it is
	 * confirmed (sec 2199). */
	view.select(view.successions_list(), 0);
	node.confirmed = 1;
	CHECK(view.refresh() && view.successions_list()->currentRow() == 0, "a re-key confirmed elsewhere was let go of");
	node.confirmed = 0;

	/* ---- A RE-KEY AND A STAGED CHANGE CONFIRMED BY THEIR ROWS. */
	view.select(view.successions_list(), 0);
	CHECK(view.confirm_succession()
	              && asked_count(QStringLiteral("add succession ") + QLatin1String(DEV_X)) == 1,
	      "confirming a re-key did not name the old key in full");
	/* ---- A DEVICE REPLACED (sec 1716): this device first among the
	 * choices, never offered as the lost one; asked before it is sent, and
	 * sent with both full keys; a device in its own place refused. */
	CHECK(view.replace_choices()
	              == QStringList({ QStringLiteral("desk (this device)"), QStringLiteral("phone"),
	                               QStringLiteral("tablet") }),
	      "this user's hosts were not offered, this device first");
	CHECK(!view.replace(), "a replacement was sent before it was asked");
	view.choose_replaced(1, 0);
	view.ask_replace();
	CHECK(view.replace_asked() && asked_count(QStringLiteral("add succession %1 %2").arg(QLatin1String(DEV_X),
	                                                                                    QLatin1String(HERE)))
	                                      == 0,
	      "asking to replace a device sent it, or showed no question");
	/* ---- WHAT A REPLACE DOES, ALL OF IT (sec 1980): the question read as the
	 * end of the matter while a device in charge stood. */
	{
		bool said = false;

		for (QLabel *l : view.findChildren<QLabel *>())
			said = said || (l->text().startsWith(QLatin1String("Replace phone by desk (this device)?"))
			                && l->text().contains(QLatin1String("phone is taken out for all your devices")));
		CHECK(said, "the Replace question did not say the lost device is taken out for all your devices");
	}
	CHECK(view.replace()
	              && asked_count(QStringLiteral("add succession %1 %2").arg(QLatin1String(DEV_X), QLatin1String(HERE)))
	                         == 1
	              && view.successions_status()
	                         == QLatin1String("phone is replaced by desk (this device), and taken out for all your devices."),
	      "replacing the phone by this device did not name both full keys, or not say it is taken out");
	/* ---- WHAT THE QUESTION NAMED, NOT THE CHOOSERS AS THEY STAND (sec
	 * 2025): "Replace phone by desk?" answered after the tablet was chosen
	 * replaced the tablet; and a refresh that took the phone away moved
	 * the chooser to the tablet under the standing question. */
	{
		const QString tablet = QStringLiteral("add succession %1 %2").arg(QLatin1String(DEV_Y), QLatin1String(HERE));

		view.choose_replaced(1, 0);
		view.ask_replace();
		view.choose_replaced(2, 0);
		CHECK(!view.replace_asked() && !view.replace() && asked_count(tablet) == 0
		              && view.successions_status().startsWith(QLatin1String("The choice changed after the question")),
		      "a chooser moved under the Replace question, and Replace acted on the new choice");
		view.choose_replaced(1, 0);
		view.ask_replace();
		node.no_phone = 1;
		CHECK(view.refresh() || true, "fixture: the phone gone");
		CHECK(!view.replace_asked() && !view.replace() && asked_count(tablet) == 0
		              && view.successions_status()
		                         == QLatin1String("phone is no longer among your devices; nothing was replaced."),
		      "the phone asked about went in a refresh, and Replace acted on the device the chooser fell to");
		/* AND NONE IS CHOSEN FOR IT, sec 2199. */
		view.ask_replace();
		CHECK(!view.replace_asked() && view.successions_status().startsWith(QLatin1String("Choose the device lost")),
		      "the phone gone, another device was offered to be replaced");
		node.no_phone = 0;
		CHECK(view.refresh() || true, "fixture: the phone back");
		/* A LOOK NOT ANSWERED takes no choice away. */
		view.choose_replaced(1, 0);
		node.silent = 1;
		CHECK(!view.refresh(), "fixture: one look not answered");
		node.silent = 0;
		view.ask_replace();
		CHECK(view.replace_asked(), "one look not answered, the phone was no longer chosen");
	}
	node.y_in_charge = 1;
	/* ---- THE ROOTS BY NAME (sec 1980): the tablet as the votes say it, the
	 * spare as the paper it is, this device's own key as this device's. */
	node.b_is_root = 1;
	node.b_spare = 1;
	CHECK(view.refresh(), "fixture: B the spare, in charge");
	CHECK(view.rows(view.roots_list())
	              == QStringList({ QStringLiteral("this device (aa00000000000000...)  (this host acts as it)"),
	                               QStringLiteral("the spare on paper (bb00000000000000...)"),
	                               QStringLiteral("tablet") }),
	      "a root was said by its bare key where the device or the spare is known");
	if (failures)
		for (const QString &r : view.rows(view.roots_list()))
			fprintf(stderr, "    %s\n", r.toUtf8().constData());
	node.b_is_root = 0;
	node.b_spare = 0;
	node.y_in_charge = 0;
	CHECK(view.refresh(), "fixture: as before");
	view.choose_replaced(1, 1);
	view.ask_replace();
	CHECK(!view.replace_asked() && view.successions_status() == QLatin1String("A device does not take its own place."),
	      "a device was offered to take its own place");
	CHECK(view.minimumSizeHint().width() <= 320, "the replacing made the view wider than 320 px");
	if (QTabWidget *tabs = view.findChild<QTabWidget *>()) {
		tabs->setCurrentIndex(2);
		view.choose_replaced(2, 0);
		view.ask_replace();
		fzn_test_shot(&view, "governance_view_rekeys");
		view.choose_replaced(1, 1);
		view.ask_replace();
		tabs->setCurrentIndex(0);
	}

	view.select(view.staged_list(), 0);
	CHECK(view.confirm_staged() && view.rows(view.staged_list()).isEmpty(),
	      "confirming a staged change did not send its token, or it stayed listed");

	/* ---- A PROFILE PICKED stays so over a look, sec 2202, until it is used. */
	{
		QComboBox *box = nullptr;

		for (QComboBox *b : view.findChildren<QComboBox *>())
			if (b->findText(QStringLiteral("vault")) >= 0)
				box = b;
		if (box)
			box->setCurrentText(QStringLiteral("vault"));
		CHECK(box && view.refresh() && box->currentText() == QLatin1String("vault")
		              && view.preset_choices().size() == 2,
		      "a look put the profile in force back over the one picked");
		node.silent = 1;
		(void)view.refresh();
		node.silent = 0;
		CHECK(box && box->currentText() == QLatin1String("vault") && view.refresh()
		              && box->currentText() == QLatin1String("vault"),
		      "a silent look dropped the profile picked");
		/* USED, it is the one in force, and what is in force is followed again,
		 * past one that is not among the choices. */
		in_force = QStringLiteral("vault");
		(void)view.refresh();
		in_force = QStringLiteral("another");
		(void)view.refresh();
		in_force = QStringLiteral("vault");
		(void)view.refresh();
		CHECK(box && box->currentText() == QLatin1String("vault"), "a profile set elsewhere was not followed");
		in_force = QStringLiteral("userd");
		CHECK(view.refresh() && box && box->currentText() == QLatin1String("userd"), "the profile in force was not shown");
	}

	/* ---- A PROFILE CHOSEN. */
	CHECK(view.choose_preset(QStringLiteral("vault"))
	              && asked_count(QStringLiteral("set preset vault")) == 1,
	      "choosing a profile did not ask the node");

	/* ---- EVERY ROW WHOLE AT 320 px (fuzzypickles' 20261207T1431Z): the
	 * Roots row was cut at "(this host acts as"; each row now wraps
	 * within its list. */
	{
		QTabWidget *tabs = view.findChild<QTabWidget *>();
		bool whole = tabs != nullptr;

		view.resize(320, 700);
		view.show();
		for (int tab : { 0, 2 }) {
			QListWidget *list = tab ? view.successions_list() : view.roots_list();

			if (!tabs)
				break;
			tabs->setCurrentIndex(tab);
			QCoreApplication::processEvents();
			for (int r = 0; r < list->count(); r++)
				whole = whole && list->visualItemRect(list->item(r)).width() <= list->viewport()->width()
				        && list->visualItemRect(list->item(r)).height() > 0;
			whole = whole && list->count() > 0;
		}
		CHECK(whole, "a governance row ran past its list's width at 320 px");
		if (tabs)
			tabs->setCurrentIndex(0);
		view.hide();
	}

	fzn_test_shot(&view, "governance_view");

	/* ---- A NODE THAT DOES NOT ANSWER SAYS SO, in each part. */
	node.silent = 1;
	CHECK(!view.refresh(), "a silent node was read as answering");
	CHECK(view.roots_status().contains(QLatin1String("did not answer"))
	              && view.votes_status().contains(QLatin1String("did not answer"))
	              && view.successions_status().contains(QLatin1String("did not answer"))
	              && view.staged_status().contains(QLatin1String("did not answer"))
	              && view.preset_status().contains(QLatin1String("did not answer"))
	              && view.rows(view.roots_list()).isEmpty(),
	      "a silent node was not said to be silent in every part");

	printf("governance_view_test: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
