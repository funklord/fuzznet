/*
 * logins_view_test -- who may log in, as a widget, sec 1737, against a
 * scripted node behind the ask callback: the audience's logins listed with
 * what each carries; a name typed without a source saved as `login:NAME`,
 * with its attributes and its password asked of the node; a login chosen
 * filling the fields, and removed; a try answered admitted and refused,
 * with why; another audience asked; none said so; the row chosen and the
 * fields being typed in kept across a host's refresh; an audience of two
 * words refused, never sent; and a node that does not answer.
 */

#include "../logins_view.h"
#include "shot.h"

#include <QApplication>
#include <QLineEdit>
#include <QListWidget>
#include <QScrollBar>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                     \
	do {                                                                                  \
		checks++;                                                                     \
		if (!(cond)) {                                                                \
			failures++;                                                           \
			fprintf(stderr, "  FAIL logins_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                             \
	} while (0)

#define PHONE "ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12"
#define LAPTOP "cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34"
#define OTHER "ef56ef56ef56ef56ef56ef56ef56ef56ef56ef56ef56ef56ef56ef56ef56ef56"
static int silent, carol_added, phone_gone, paged, older;
static int password_silent, password_refused;
static char said_older[300], said_grant[300];
static int checkers = 1;
#define HOST_HERE "1111111111111111111111111111111111111111111111111111111111111111"
#define HOST_PHONE "2222222222222222222222222222222222222222222222222222222222222222"
#define HOST_DESK "3333333333333333333333333333333333333333333333333333333333333333"
static char said_set[300], said_password[300], said_remove[300], said_ask[300], asked[300];

static int vlan_moved; /* alice's network changed since it was listed */

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (strncmp(line, "list login-", 11u) != 0 && strncmp(line, "get setting ", 12u) != 0
	    && strncmp(line, "list sibling", 12u) != 0)
		snprintf(asked, sizeof(asked), "%s", line);
	if (silent)
		return 0;
	/* MORE THAN A PAGE: the next asked after the last row's name. */
	if (paged && !strcmp(line, "list login network"))
		return (size_t)snprintf(reply, cap, "ok 0 2 1 login:a%%25b,x login:bob,-\n");
	if (paged && !strcmp(line, "list login network after login:bob"))
		return (size_t)snprintf(reply, cap, "ok 2 1 0 login:zed,-\n");
	if (!strcmp(line, "list login network"))
		return vlan_moved ? (size_t)snprintf(reply, cap, "ok 0 2 0 login:alice,vlan=99 login:bob,-\n")
		                  : (size_t)snprintf(reply, cap, carol_added ? "ok 0 3 0 login:alice,vlan=20%%20zone=guest "
		                                                  "login:bob,- login:carol,vlan=30\n"
		                                                : "ok 0 2 0 login:alice,vlan=20%%20zone=guest "
		                                                  "login:bob,-\n");
	if (!strcmp(line, "get setting estate auth/method/network"))
		return (size_t)(older ? snprintf(reply, cap, "ok admin %s\n", older == 2 ? "other%20mschap" : "mschap")
		                      : snprintf(reply, cap, "ok absent\n"));
	if (!strncmp(line, "set setting estate auth/method/", 31u)) {
		snprintf(said_older, sizeof(said_older), "%s", line);
		older = 1;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strncmp(line, "remove setting estate auth/method/", 34u)) {
		snprintf(said_older, sizeof(said_older), "%s", line);
		older = 0;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strncmp(line, "list login-authority ", 21u)) {
		if (checkers < 0)
			return (size_t)snprintf(reply, cap, "error unknown\n");
		return (size_t)snprintf(reply, cap,
		                        checkers == 3   ? "ok 1 " HOST_PHONE ",away\n"
		                        : checkers == 2 ? "ok 2 " HOST_PHONE ",answers " HOST_HERE ",here\n"
		                                        : "ok 1 " HOST_HERE ",here\n");
	}
	if (!strcmp(line, "list sibling 0"))
		return (size_t)snprintf(reply, cap, "ok 2 0 " HOST_PHONE ",192.0.2.4:4000,paired,9,phone " HOST_DESK
		                                    ",-,unpaired,-,desk\n");
	if (!strncmp(line, "grant auth ", 11u)) {
		snprintf(said_grant, sizeof(said_grant), "%s", line);
		checkers = 2;
		return (size_t)snprintf(reply, cap, "ok h01\n");
	}
	if (!strcmp(line, "list login printers") || !strcmp(line, "list login config"))
		return (size_t)snprintf(reply, cap, "ok 0 0 0\n");
	if (!strcmp(line, "get login-password login:carol"))
		return (size_t)snprintf(reply, cap, "%s\n", strlen(said_password) < 48u ? "ok short" : "ok kept");
	if (!strcmp(line, "list login-certificate"))
		return (size_t)snprintf(reply, cap, phone_gone
		                        ? "ok 0 2 0 login:alice," LAPTOP ",- login:bob," OTHER ",bob\n"
		                        : "ok 0 3 0 login:alice," PHONE ",alice's%%20phone login:alice," LAPTOP
		                          ",- login:bob," OTHER ",bob\n");
	if (!strncmp(line, "remove login-certificate ", 25u)) {
		phone_gone = !strcmp(line + 25, PHONE);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strncmp(line, "set login-password ", 19u)) {
		snprintf(said_password, sizeof(said_password), "%s", line);
		/* SET, AND NOT ANSWERED FOR; OR REFUSED (sec 2028). */
		if (password_silent)
			return 0;
		if (password_refused)
			return (size_t)snprintf(reply, cap, "error the password store is full\n");
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strncmp(line, "set login ", 10u)) {
		snprintf(said_set, sizeof(said_set), "%s", line);
		carol_added = 1;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strncmp(line, "remove login ", 13u)) {
		snprintf(said_remove, sizeof(said_remove), "%s", line);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "ask login network password login:alice right"))
		return (size_t)snprintf(reply, cap, "ok admit login:alice kept %064d vlan=20\n", 0);
	if (!strncmp(line, "ask login ", 10u)) {
		snprintf(said_ask, sizeof(said_ask), "%s", line);
		if (strstr(line, " flood"))
			return (size_t)snprintf(reply, cap, "ok busy 3 %064d\n", 0);
		return (size_t)snprintf(reply, cap, "ok refuse wrong%%20password %064d\n", 0);
	}
	return (size_t)snprintf(reply, cap, "error unknown\n");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_logins_view v(node, nullptr);
	QListWidget *list = v.findChild<QListWidget *>();

	CHECK(v.refresh() && !strcmp(asked, "list login network"), "the network's logins were not asked");
	CHECK(v.rows() == QStringList({ "alice -- vlan=20 zone=guest", "bob" }),
	      "the logins were not each with what it carries");

	/* SAVED, a bare name as the estate's own kind. */
	v.fill(QStringLiteral("carol"), QStringLiteral("vlan=30"), QStringLiteral("s3cret pw"));
	CHECK(v.who() == QStringLiteral("login:carol"), "a bare name was not taken as login:NAME");
	CHECK(v.save() && !strcmp(said_set, "set login network login:carol vlan=30")
	              && !strcmp(said_password, "set login-password login:carol s3cret%20pw")
	              && v.status() == QStringLiteral("carol may log in to network.")
	              && v.rows().size() == 3,
	      "a login was not saved with what it carries and its password");
	{
		QLineEdit *pw = nullptr;

		for (QLineEdit *e : v.findChildren<QLineEdit *>())
			if (e->echoMode() == QLineEdit::Password)
				pw = e;
		CHECK(pw && pw->text().isEmpty(), "the password was left in its field after saving");
	}
	said_password[0] = '\0';
	v.fill(QStringLiteral("bob"), QString(), QString());
	CHECK(v.save() && !strcmp(said_set, "set login network login:bob") && !said_password[0],
	      "a login saved with no password asked for one, or carried attributes");

	/* A PASSWORD FOR ONE THERE IS, its name typed and nothing said of what it carries, sec 2420:
	 * that stays, and is taken away only where the person empties it. */
	v.fill(QStringLiteral("alice"), QString(), QStringLiteral("a new one"));
	CHECK(v.save() && !strcmp(said_set, "set login network login:alice vlan=20 zone=guest"),
	      "a password set anew took what the login carried away");
	v.choose(0);
	vlan_moved = 1;
	CHECK(v.save() && !strcmp(said_set, "set login network login:alice vlan=99"),
	      "what a login carried, changed in another window, was put back with a password");
	vlan_moved = 0;
	(void)v.refresh();
	v.choose(1);
	v.choose(0);
	{
		QLineEdit *carries = nullptr;

		for (QLineEdit *e : v.findChildren<QLineEdit *>())
			if (e->accessibleName() == QStringLiteral("What the login carries"))
				carries = e;
		if (carries)
			carries->clear();
		CHECK(carries && v.save() && !strcmp(said_set, "set login network login:alice"), "what a login carried could not be taken away");
	}
	/* CHANGED AND CHANGED BACK, sec 2420: the second was taken for not typed in, and the window
	 * said that it was saved. */
	v.choose(1);
	v.fill(QStringLiteral("dora"), QStringLiteral("vlan=20"), QString());
	CHECK(v.save() && !strcmp(said_set, "set login network login:dora vlan=20"), "fixture: one with a network");
	for (QLineEdit *e : v.findChildren<QLineEdit *>())
		if (e->accessibleName() == QStringLiteral("What the login carries"))
			for (const char *now : { "vlan=30", "vlan=20" }) {
				e->setFocus();
				e->selectAll();
				e->insert(QLatin1String(now));
				said_set[0] = '\0';
				CHECK(v.who() == "login:dora" && v.save() && QString(said_set) == QStringLiteral("set login network login:dora ") + now,
				      qPrintable(QStringLiteral("a login given %1 was saved with %2").arg(now, said_set)));
			}
	said_password[0] = '\0';
	/* CHOSEN, its fields filled; removed. */
	v.choose(0);
	CHECK(v.who() == QStringLiteral("login:alice"), "choosing a login did not fill who");
	/* ITS DEVICES, one taken away when asked for twice. */
	CHECK(v.devices() == QStringList({ "alice's phone -- ab12ab12ab12ab12", "a device, certificate cd34cd34cd34cd34" }),
	      "the chosen login's devices were not shown, or another's were");
	v.resize(320, 760);
	fzn_test_shot(&v, "logins_view_devices");
	CHECK(!v.remove_device() && !phone_gone, "a device was taken away with none chosen");
	v.choose_device(0);
	CHECK(v.refresh() && !v.remove_device() && !phone_gone && v.status().startsWith(QStringLiteral("Press it again")),
	      "a device was taken away unasked, or the one chosen was lost across a refresh");
	CHECK(v.remove_device() && phone_gone && v.devices() == QStringList({ "a device, certificate cd34cd34cd34cd34" })
	              && v.status() == QStringLiteral("alice's phone -- ab12ab12ab12ab12 can no longer log in as alice."),
	      "the device asked for twice was not taken away alone");
	CHECK(!v.remove() && !said_remove[0] && v.status().startsWith(QStringLiteral("Press Remove again")),
	      "a login was removed at the first press");
	CHECK(v.remove() && !strcmp(said_remove, "remove login network login:alice")
	              && v.status() == QStringLiteral("alice may no longer log in to network."),
	      "the chosen login was not removed");

	/* TRIED. */
	v.fill(QStringLiteral("alice"), QString(), QStringLiteral("right"));
	CHECK(v.try_login() && v.status() == QStringLiteral("alice would be let in."),
	      "a right password was not said to let in");
	v.fill(QStringLiteral("alice"), QString(), QStringLiteral("wrong"));
	CHECK(!v.try_login() && v.status() == QStringLiteral("alice would be refused: wrong password."),
	      "a refusal was not said with why");
	/* NOT TRIED, sec 1750: a node busy with others has refused nobody. */
	v.fill(QStringLiteral("alice"), QString(), QStringLiteral("flood"));
	CHECK(!v.try_login()
	              && v.status()
	                         == QStringLiteral("alice was not tried: too many logins at once, ask again in 3 s."),
	      "a busy node was said to refuse");

	/* OLDER DEVICES, sec 1753: what it keeps said first, then done; and one
	 * other form the audience takes left as it was. */
	CHECK(!v.older() && !v.turn_older() && !said_older[0]
	              && v.status().contains(QStringLiteral("would let in whoever stole it")),
	      "older devices were let in at one press, or its cost was not said");
	fzn_test_shot(&v, "logins_view_older");
	CHECK(v.turn_older() && v.older() && !strcmp(said_older, "set setting estate auth/method/network mschap")
	              && v.status().contains(QStringLiteral("set once more")),
	      "older devices were not let in, or the passwords to set again not said");
	older = 2;
	CHECK(v.refresh() && v.older() && !v.turn_older() && v.turn_older()
	              && !strcmp(said_older, "set setting estate auth/method/network other"),
	      "older devices kept out took another form with them");
	older = 1;
	CHECK(v.refresh() && !v.turn_older() && v.turn_older()
	              && !strcmp(said_older, "remove setting estate auth/method/network") && !v.older(),
	      "older devices were not kept out");

	/* WHO CHECKS THEM, sec 1754: one alone is warned of, and another let. */
	CHECK(v.checkers() == QStringList({ "This device -- checks passwords", "phone -- does not", "desk -- does not" })
	              && v.checkers_note().startsWith(QStringLiteral("Only one does. While it is off, nobody gets into network")),
	      "the devices that check passwords were not shown, or one alone was not warned of");
	CHECK(!v.let_check() && !said_grant[0], "a device was let check passwords with none chosen");
	v.choose_checker(1);
	CHECK(v.refresh() && !v.let_check() && !said_grant[0]
	              && v.status().startsWith(QStringLiteral("Press it again: phone will keep")),
	      "a device was let check passwords unasked, or the one chosen was lost across a refresh");
	v.resize(320, 900);
	fzn_test_shot(&v, "logins_view_checks");
	CHECK(v.let_check() && !strcmp(said_grant, "grant auth network " HOST_PHONE)
	              && v.checkers().contains(QStringLiteral("phone -- checks passwords")) && v.checkers_note().isEmpty(),
	      "the device asked for twice was not let check passwords");
	checkers = 3;
	CHECK(v.refresh() && v.checkers().contains(QStringLiteral("phone -- checks passwords, but is away"))
	              && v.checkers_note().startsWith(QStringLiteral("None of them can be reached")),
	      "nobody there to check passwords was not said");
	checkers = -1;
	CHECK(v.refresh() && !v.status().contains(QStringLiteral("unknown")), "a node that cannot say who checks made the view fail");
	checkers = 1;

	/* KEPT ACROSS A HOST'S REFRESH: the row, and what is being typed. */
	CHECK(v.devices().isEmpty(), "a removed login's devices were left on show");
	v.choose(1);
	v.fill(QStringLiteral("bob"), QStringLiteral("vlan=99"), QString());
	CHECK(v.refresh() && list->currentRow() == 1 && list->currentItem()->isSelected(),
	      "a refresh dropped the login chosen");
	{
		QLineEdit *attrs = nullptr;

		for (QLineEdit *e : v.findChildren<QLineEdit *>())
			if (e->accessibleName() == QStringLiteral("What the login carries"))
				attrs = e;
		CHECK(attrs && attrs->text() == QStringLiteral("vlan=99"),
		      "a refresh filled again the fields being typed in");
	}

	paged = 1;
	CHECK(v.refresh() && v.rows() == QStringList({ "a%b -- x", "bob", "zed" }),
	      "a list of two pages was not read to its end, each after the last");
	paged = 0;
	CHECK(v.refresh(), "fixture: one page again");

	/* PHONE WIDTH: nothing past the edge. */
	v.resize(320, 600);
	v.show();
	QApplication::processEvents();
	CHECK(list->horizontalScrollBar()->maximum() == 0, "a login ran past the edge at 320 px");
	fzn_test_shot(&v, "logins_view");

	/* ANOTHER AUDIENCE, with none. */
	v.set_audience(QStringLiteral("printers"));
	CHECK(!strcmp(asked, "list login printers") && v.rows().isEmpty()
	              && v.status() == QStringLiteral("Nobody may log in to printers yet."),
	      "another audience with no logins was not said so");
	/* A MACHINE'S DOOR takes no short password, and says it is a wrong one: so it is said
	 * here, and of no other audience (above). */
	v.set_audience(QStringLiteral("config"));
	v.fill(QStringLiteral("carol"), QString(), QStringLiteral("s3cret pw"));
	CHECK(v.save() && v.status().contains(QStringLiteral("15 characters")), "a password the door takes from nobody was set with nothing said");
	v.fill(QStringLiteral("carol"), QString(), QStringLiteral("s3cret-of-twenty-let"));
	CHECK(v.save() && v.status() == QStringLiteral("carol may log in to config."), "a good password was said to be short");
	/* AN AUDIENCE OF TWO WORDS is refused, never sent: a space would make
	 * the next word the principal (fuzzypickles, 20261208T1923Z). */
	asked[0] = said_set[0] = '\0';
	v.set_audience(QStringLiteral("my wifi"));
	CHECK(!asked[0] && v.status().contains(QStringLiteral("one word")),
	      "an audience with a space was sent, or not said to be one word");
	v.fill(QStringLiteral("alice"), QStringLiteral("vlan=20"), QString());
	CHECK(!v.save() && !said_set[0] && !asked[0], "a login was saved under an audience with a space");
	v.set_audience(QStringLiteral("network"));
	silent = 1;
	CHECK(!v.refresh() && !v.status().isEmpty(), "a silent node was not said");

	/* A PASSWORD MADE, sec 1841: shown, another each time, and long enough for a
	 * machine's door. */
	{
		auto *field = v.findChildren<QLineEdit *>().isEmpty() ? nullptr : [&v]() -> QLineEdit * {
			for (QLineEdit *e : v.findChildren<QLineEdit *>())
				if (e->accessibleName() == QStringLiteral("Password"))
					return e;
			return nullptr;
		}();
		const QString one = v.make_password(), two = v.make_password();

		CHECK(one.size() == 23 && one != two && field && field->text() == two && field->echoMode() == QLineEdit::Normal,
		      "a password made is not shown, or is the last one again");
		/* KEPT UNTIL THE ANSWER IS READ, sec 2028: a password made and sent, the node
		 * silent, may be set, so it stays shown and is said to; refused, it stays
		 * to be saved again; taken, it goes. */
		silent = 0;
		v.set_audience(QStringLiteral("network"));
		v.fill(QStringLiteral("carol"), QString(), QString());
		const QString made = v.make_password();
		password_silent = 1;
		CHECK(!v.save() && field && field->text() == made && field->echoMode() == QLineEdit::Normal
		              && v.status().contains(QStringLiteral("may be set")),
		      "a password made was cleared when the node did not answer for it, or not said to be maybe set");
		password_silent = 0;
		password_refused = 1;
		CHECK(!v.save() && field && field->text() == made && v.status().contains(QStringLiteral("the password store is full")),
		      "a password refused was cleared before it could be saved again");
		password_refused = 0;
		CHECK(v.save() && field && field->text().isEmpty() && v.status() == QStringLiteral("carol may log in to network."),
		      "a password taken was left shown");
	}
	if (failures) {
		fprintf(stderr, "logins_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("logins_view_test: all %d checks passed\n", checks);
	return 0;
}
