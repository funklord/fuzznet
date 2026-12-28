/* Who may do what on all one's machines, sec 1872, from a scripted node: the rules in words,
 * one made for a contact, one by a name with a password, one for a machine, and one ended. */
#include "../rules_view.h"
#include "shot.h"

#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QDateTime>
#include <QLineEdit>
#include <QMimeData>
#include <QPushButton>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(ok, why) \
	do { \
		checks++; \
		if (!(ok)) { \
			failures++; \
			fprintf(stderr, "  FAIL rules_view_test.cpp:%d: %s\n", __LINE__, why); \
		} \
	} while (0)

#define CARA "4444444444444444444444444444444444444444444444444444444444444444"
#define HERE "1111111111111111111111111111111111111111111111111111111111111111"
#define NAS "2222222222222222222222222222222222222222222222222222222222222222"
#define M1 "0123456789abcdef"
#define M2 "fedcba9876543210"

static const char ADA_CARD[] =
        "FZC1:AGKABOAB5RTAQKIVKUKS5DNW2F3EPQ3CRYRAE62BBN4G27PMAGNMWCD3ZG6ADBHMMYECSFKVCUXI3NWROZD4GYUOEIBHWQILPBWX33ABTLFQQ66JXRMNXJL334Q7JRLBB7LHXQTYC3G2RVJ2HDHUP4DM4M6WIPHY2L7HIAAAAAAGWCEPJGQ6YTQCYILIFBWOA66"
        "DZFW5THTYQUVRSTO7LZTLYD4E5NPNVOETSPKNOLOFWNBX2TZYA6ZPAYDWSPPXZQGF2EMLSQ6WIL5WXRHFN3AOBEYTENZOGAXDALRRUYIAAAADMFSGCAAAAAAAAAAAAACHWM4M336JJFCEDWS3PT4PN2YOAIX2T7L6CQAABMHQCITSLJ2T3APVPAVFMCHC2U4VQRUXGL5LCAZLPEUGQI7XZK2B26L7GP64DBYF";

static QStringList held, added, members;
static QByteArray contact;
static QByteArray logins;
static bool old, refused, nas_gone;
static int made;
static QByteArray from = "none";
#define SELF "3333333333333333333333333333333333333333333333333333333333333333"

static size_t node(void *, const char *line, char *reply, size_t cap)
{
	const QByteArray l(line);

	if (old && l.contains("rule"))
		return (size_t)snprintf(reply, cap, "unsupported\n");
	if (l == "list rule 0")
		return (size_t)snprintf(reply, cap, "ok 0 %d 0%s%s\n", (int)held.size(), held.isEmpty() ? "" : " ", held.join(' ').toUtf8().constData());
	if (l.startsWith("add rule member ")) {
		members << QString::fromUtf8(l.mid(16));
		return (size_t)snprintf(reply, cap, "ok 0000abcd\n");
	}
	if (l == "list rule member 0") {
		QStringList rows;
		for (const QString &m : std::as_const(members))
			rows << "0000abcd," + m.section(' ', 0, 0) + "," + m.section(' ', 1);
		return (size_t)snprintf(reply, cap, "ok 0 %d 0%s%s\n", (int)rows.size(), rows.isEmpty() ? "" : " ", rows.join(' ').toUtf8().constData());
	}
	if (l == "remove rule member 0000abcd") {
		members.clear();
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (l.startsWith("add rule ")) {
		if (refused)
			return (size_t)snprintf(reply, cap, "denied only one in charge may say so\n");
		QList<QByteArray> w = l.mid(9).split(' ');
		/* AN EXCEPTION, sec 1935, listed as still- and its level. */
		if (w[0] == "still") {
			w.removeFirst();
			w[0] = "still-" + w[0];
		}
		const QString id = QString::number(++made).rightJustified(8, '0');
		const QByteArray until = w.size() == 5 ? w.takeAt(3).mid(6) : QByteArray("0");
		added << QString::fromUtf8(l);
		held << QString("%1,%2,%3,%4,%5,%6").arg(id, w[0], w[1], QString(w[2]).replace(',', '+'), until, w[3]);
		return (size_t)snprintf(reply, cap, "ok %s\n", id.toLatin1().constData());
	}
	if (l.startsWith("remove rule ")) {
		for (int i = 0; i < held.size(); i++)
			if (held[i].startsWith(QString::fromUtf8(l.mid(12))))
				held.removeAt(i);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (l.startsWith("add contact ")) {
		contact = l.mid(12);
		return (size_t)snprintf(reply, cap, "ok %064d\n", 9);
	}
	if (l == "list contact 0")
		return (size_t)snprintf(reply, cap, "ok 1 0 cara," CARA "\n");
	if (l == "list machine")
		return (size_t)snprintf(reply, cap, nas_gone ? "ok 1 " M1 "," HERE "\n" : "ok 2 " M2 "," NAS " " M1 "," HERE "\n");
	if (l.startsWith("list sibling"))
		return (size_t)snprintf(reply, cap, "ok 1 0 " NAS ",127.0.0.1:4000,paired,3,nas\n");
	if (l == "list login config")
		return (size_t)snprintf(reply, cap, "ok 0 0 0\n");
	if (l.startsWith("set login config ") || l.startsWith("set login-password ")) {
		logins += l + '\n';
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (l == "get rule default")
		return (size_t)snprintf(reply, cap, "ok %s\n", from.constData());
	if (l.startsWith("set rule default ")) {
		/* THE NODE'S GUARD, sec 1888: nobody left to manage everything. */
		if (l.endsWith(" deny") && !held.join(' ').contains(",manage,everything,all,0,fuzznet:" SELF))
			return (size_t)snprintf(reply, cap, "denied nobody would manage everything\n");
		from = l.mid(17) == "default" ? QByteArray("allow default") : l.mid(17);
		return (size_t)snprintf(reply, cap, "ok %s\n", from.constData());
	}
	if (l == "get identity")
		return (size_t)snprintf(reply, cap, "ok " HERE " " SELF "\n");
	if (l.startsWith("get login-password "))
		return (size_t)snprintf(reply, cap, "ok none\n");
	return (size_t)snprintf(reply, cap, "unsupported\n");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_rules_view v(node, nullptr);

	v.resize(360, 640);
	v.show();
	CHECK(v.refresh() && v.known() && !v.count() && v.rules().isEmpty(), "an estate with no rule has some");
	CHECK(v.places().size() == 3 && v.places()[0] == "on every machine" && v.places().contains("on nas") && v.places().contains("on this one"),
	      "the machines are not offered by their names");

	/* A CONTACT, AS THEMSELVES: by the name this user knows them by, and no password. */
	CHECK(v.let_in("cara", 1) && added.last() == "add rule look everything all fuzznet:" CARA && logins.contains("set login config fuzznet:" CARA)
	              && !logins.contains("password") && v.given().isEmpty(),
	      "a contact is not let in as themselves");
	CHECK(v.rules() == QStringList{ "cara may look at everything on every machine" } && v.status().contains("as themselves"), "a rule is not said in words");

	/* BY A NAME, managing one machine for a week, with a password shown once. */
	const int nas = (int)v.places().indexOf("on nas");
	const qint64 now = QDateTime::currentSecsSinceEpoch();
	CHECK(v.let_in(" al ", 3, nas, 7 * 86400) && added.last().startsWith("add rule manage everything " M2 " until=")
	              && qAbs(added.last().section("until=", 1).section(' ', 0, 0).toLongLong() - now - 7 * 86400) < 5 && added.last().endsWith(" login:al"),
	      "a rule for one machine and a week is something else");
	CHECK(v.given().startsWith("Name: al\nPassword: ") && logins.contains("set login-password login:al "), "there is no password to give them");
	CHECK(v.rules().size() == 2 && v.rules()[1].startsWith("al may manage everything on nas, until "), "its machine or its end is not said");
	fzn_test_shot(&v, "rules_view");
	/* THE PASSWORD COPIED AS A SECRET, sec 2045: on the clipboard as plain
	 * text it went wherever was pasted next, and into a clipboard's history. */
	{
		QPushButton *copy = nullptr;

		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Copy it for them")
				copy = b;
		QGuiApplication::clipboard()->clear();
		if (copy)
			copy->click();
		const QMimeData *copied = QGuiApplication::clipboard()->mimeData();
		CHECK(copy && copied && copied->text() == v.given() && copied->data("x-kde-passwordManagerHint") == "secret",
		      "the password to give was not copied, or not as a secret");
	}

	/* THE MACHINE CHOSEN GONE, sec 2199: a rule for it is not made for every machine. */
	{
		QComboBox *where = nullptr;
		QLineEdit *who = nullptr;
		QPushButton *let = nullptr;
		const int had = (int)added.size();

		for (QComboBox *c : v.findChildren<QComboBox *>())
			if (c->accessibleName() == "On which machine")
				where = c;
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Let in")
				let = b;
		who = v.findChild<QLineEdit *>();
		CHECK(where && who && let, "fixture: where, who and Let in");
		if (where && who && let) {
			where->setCurrentIndex(nas);
			CHECK(v.refresh() && where->currentText() == "on nas", "a machine chosen is let go by a look");
			nas_gone = true;
			CHECK(v.refresh() && v.status().contains("\"on nas\", is not among yours"), "the machine chosen went, unsaid");
			who->setText("dave");
			let->click();
			CHECK((int)added.size() == had && v.status() == "Choose on which machine.", "a rule for one machine was made for all of them");
			nas_gone = false;
			CHECK(v.refresh() && where->currentIndex() < 0, "one more look chose every machine by itself");
			where->setCurrentIndex(nas);
			let->click();
			CHECK((int)added.size() == had + 1 && added.last() == "add rule look everything " M2 " login:dave" && v.end((int)v.count() - 1),
			      "chosen again, the machine is not the one the rule is for");
			added.removeLast();
			where->setCurrentIndex(0);
			who->clear();
		}
	}

	/* A PROGRAM'S OWN PART, by both its names. */
	v.offer({ "raid", "raidlong" }, "your arrays");
	CHECK(v.let_in("bo", 2) && added.size() == 4 && added[2] == "add rule use raid all login:bo" && added[3] == "add rule use raidlong all login:bo"
	              && v.rules().last() == "bo may use your arrays on every machine",
	      "a program of two names is let by one of them");

	CHECK(v.end(0) && v.count() == 3 && !v.rules().join('|').contains("cara") && v.status().contains("Ended, on every machine: cara"), "a rule ended stays");
	/* BY THEIR CARD, sec 1878: a contact by the name it offers, and let in as themselves. */
	v.offer({}, "");
	CHECK(v.let_in(QString(" ") + ADA_CARD + " ", 3) && contact.startsWith("ada FZC1:") && added.last().startsWith("add rule manage everything all fuzznet:")
	              && logins.contains("set login config fuzznet:" + added.last().section("fuzznet:", 1).toUtf8()) && v.given().isEmpty()
	              && v.status().startsWith("ada may come in as themselves"),
	      "a card does not let its person in");
	contact.clear();
	CHECK(!v.let_in("FZC1:AAAA", 3) && contact.isEmpty() && v.status().contains("not a card"), "what is no card lets somebody in");
	CHECK(!v.end(99) && !v.let_in("  ", 1) && v.status().startsWith("Say who"), "nobody is let in, or nothing is ended");

	/* FROM EITHER END, sec 1888: starting from nothing gives this person everything first, once. */
	CHECK(v.from() == -1, "an estate that says nothing starts from something");
	const int had = (int)held.size();
	CHECK(v.start_from(0) && from == "deny" && added.last() == "add rule manage everything all fuzznet:" SELF && v.from() == 0
	              && v.rules().contains("You may manage everything on every machine") && v.status().contains("You may still do everything"),
	      "starting from nothing does not keep this person first");
	CHECK(v.start_from(0) && (int)held.size() == had + 1, "starting from nothing a second time gives the person everything twice");
	const QByteArray logins_had = logins;
	CHECK(v.let_in("cara", 0) && added.last() == "add rule nothing everything all fuzznet:" CARA && logins == logins_had
	              && v.rules().contains("cara may not touch everything on every machine") && v.status().contains("may not touch"),
	      "taking everything away from somebody is said as something else, or gives them a login");
	CHECK(v.let_in("machine:all", 0) && v.rules().contains("Every machine may not touch everything on every machine")
	              && v.let_in("machine:" M2, 3) && v.rules().contains("The machine nas may manage everything on every machine")
	              && v.status() == "The machine nas may do it now."
	              && v.let_in("group:admins", 3) && v.rules().contains("Everyone in admins may manage everything on every machine")
	              && v.given().isEmpty() && v.status() == "Everyone in admins may do it now.",
	      "a machine as who is not said by its name");
	/* GROUPS' MEMBERS, sec 1892: put in by a contact's name, shown by it, taken out. */
	CHECK(v.put_in_group("cara", "admins") && members.size() == 1 && members[0] == "admins fuzznet:" CARA
	              && v.rules().contains("cara is in the group admins") && v.status().contains("in the group admins now"),
	      "a contact was not put in a group by their name");
	CHECK(v.end((int)v.rules().indexOf("cara is in the group admins")) && members.isEmpty() && v.status().startsWith("Out of the group"),
	      "a member was not taken out");
	CHECK(!v.put_in_group("cara", " ") && v.status().startsWith("Say who"), "a member of no group was asked for");
	fzn_test_shot(&v, "rules_view_from");
	CHECK(v.start_from(1) && from == "allow" && v.from() == 1 && v.status().startsWith("Everything is allowed"), "starting from everything");
	CHECK(v.start_from(-2) && from == "allow default" && v.from() == -2 /* FZN_RPC_RULE_FROM_BUILT */
	              && v.status().contains("as this host starts"),
	      "following the host again is not shown as chosen, sec 1935");
	CHECK(v.let_in("guest", 2 + FZN_RULES_VIEW_STILL) && added.last() == "add rule still use everything all login:guest"
	              && v.rules().join('\n').contains("may still use everything on every machine, whatever is taken away"),
	      "an exception was not made, or not shown");
	CHECK(v.start_from(1) && from == "allow", "starting from everything again");
	const int before = (int)added.size();
	refused = true;
	CHECK(!v.let_in("cara", 1) && v.status().contains("only one in charge") && added.size() == before, "why not is not said");

	/* A NODE OF BEFORE THE RULES. */
	old = true;
	(void)v.refresh();
	CHECK(!v.known(), "a node that knows of no rules is said to");
	printf("rules_view_test: %d checks, %d failure(s)\n", checks, failures);
	return failures != 0;
}
