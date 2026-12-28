/* Which machine a window configures, sec 1834: the machines listed, one
 * chosen, a line asked of it through this one's node and its answer read; and
 * answering, silent and refusing each said, the last with its button. */
#include "../connect_view.h"
#include "keyboard.h"
#include "../rpc_ask.h"
#include "shot.h"

#include <QApplication>
#include <QComboBox>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(ok, why) \
	do { \
		checks++; \
		if (!(ok)) { \
			failures++; \
			fprintf(stderr, "  FAIL connect_view_test.cpp:%d: %s\n", __LINE__, why); \
		} \
	} while (0)

#define SELF "1111111111111111111111111111111111111111111111111111111111111111"
#define BACKUP "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
#define PHONE "2222222222222222222222222222222222222222222222222222222222222222"

#define SHOP "3333333333333333333333333333333333333333333333333333333333333333"

static bool off, allowed, shop_all, by_key, known;
static char named[80] = "-";
static const char *visit = "";
static char last[600];

static bool no_invites;
static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (off)
		return 0;
	snprintf(last, sizeof last, "%s", line);
	if (!strcmp(line, "get identity"))
		return (size_t)snprintf(reply, cap, "ok " SELF " " SELF "\n");
	if (!strcmp(line, "list sibling 0"))
		return (size_t)snprintf(reply, cap, "ok 2 0 " BACKUP ",192.0.2.3:4000,paired,9,backup03 " PHONE ",-,paired,9,-\n");
	if (!strcmp(line, "rrpc line at " BACKUP " get identity"))
		return allowed ? (size_t)snprintf(reply, cap, "ok ok%%20" BACKUP "%%20" SELF "%%0a\n")
		               : (size_t)snprintf(reply, cap, "ok denied%%20not%%20there%%0a\n");
	if (!strcmp(line, "rrpc line at " BACKUP " set setting host host/idle-off 600"))
		return (size_t)snprintf(reply, cap, "ok ok%%0a\n");
	if (!strncmp(line, "rrpc line at " PHONE, 13 + 64))
		return (size_t)snprintf(reply, cap, "error the host did not answer\n");
	if (!strcmp(line, "set setting host=" BACKUP " remote/admin on")) {
		allowed = true;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	/* A MACHINE THAT IS NONE OF THIS USER'S, sec 1835. */
	if (!strncmp(line, "add visit ", 10)) {
		by_key = !strcmp(line, "add visit FZL1:AAAA key");
		if (known && !strncmp(line, "add visit " SHOP " ", 75))
			return (size_t)snprintf(reply, cap, "ok " SHOP "\n");
		if (strncmp(line, "add visit FZL1:AAAA ", 20) != 0)
			return (size_t)snprintf(reply, cap, "malformed that is no visit code\n");
		return (size_t)snprintf(reply, cap, "ok " SHOP "\n");
	}
	if (!strcmp(line, "list visited 0"))
		return !known ? (size_t)snprintf(reply, cap, "ok 0 0 0\n")
		              : (size_t)snprintf(reply, cap, "ok 0 1 0 " SHOP ",login:al,192.0.2.9:29300,1765756800,%s\n", named);
	if (!strncmp(line, "set visited " SHOP, 76)) {
		snprintf(named, sizeof named, "%s", line[76] ? line + 77 : "-");
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "remove visited " SHOP)) {
		known = false;
		return (size_t)snprintf(reply, cap, "ok 1\n");
	}
	if (!strcmp(line, "list visit 0"))
		return !visit[0] ? (size_t)snprintf(reply, cap, "ok 0 0 0\n")
		                 : (size_t)snprintf(reply, cap, "ok 0 1 0 " SHOP ",%s,192.0.2.9:29300,%s,config,0,0\n",
		                            by_key ? "fuzznet:" SELF : "login:al", visit);
	if (!visit[0] && !strncmp(line, "rrpc line at " SHOP, 13 + 64))
		return (size_t)snprintf(reply, cap, "error that visit is over: log in again\n");
	if (!strcmp(line, "rrpc line at " SHOP " get visit"))
		return (size_t)snprintf(reply, cap, "ok ok%%20login:al%%20config%%20%s%%0a\n", shop_all ? "admin" : "granted");
	if (!strcmp(line, "rrpc line at " SHOP " add invite delegable"))
		return (size_t)snprintf(reply, cap, no_invites ? "ok denied%%20not%%20here%%0a\n" : "ok ok%%20FZI1:ABCDEF%%0a\n");
	if (!strcmp(line, "remove visit " SHOP)) {
		visit = "";
		return (size_t)snprintf(reply, cap, "ok 1\n");
	}
	return (size_t)snprintf(reply, cap, "unsupported\n");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_connect_view v(node, nullptr);
	auto *box = v.findChild<QComboBox *>();
	char reply[600];
	int changes = 0;

	v.on_changed([&]() { changes++; });
	CHECK(v.answering() && v.chosen().isEmpty() && v.status() == QStringLiteral("Configuring this machine."),
	      "it did not begin at this machine, answering");
	CHECK(box && box->count() == 4 && box->itemText(3) == "Another machine..." && box->itemText(1) == "backup03" && box->itemText(2) == "a device 22222222",
	      "this user's machines are not listed, by name where they have one");
	CHECK(fzn_connect_view::ask(v.ask_ctx(), "list sibling 0", reply, sizeof reply) && !strcmp(last, "list sibling 0"),
	      "a page's line was not asked of this machine as it stands");

	/* REFUSED, and let: the button is this machine's setting of that one. */
	CHECK(!v.choose(BACKUP) && changes == 1 && v.offers_to_let()
	              && v.status() == QStringLiteral("backup03 takes no changes from your other devices."),
	      "a machine refusing was not said to, or not offered to be let");
	CHECK(v.let_it() && !strcmp(last, "set setting host=" BACKUP " remote/admin on") && !v.offers_to_let(),
	      "letting it was not asked of this machine");
	CHECK(v.choose(BACKUP) && changes == 1 && v.status() == QStringLiteral("Configuring backup03.") && !v.offers_to_let(),
	      "let, the machine is not the one configured");
	{
		const size_t n = fzn_connect_view::ask(v.ask_ctx(), "set setting host host/idle-off 600\n", reply, sizeof reply);
		CHECK(n == 3 && !memcmp(reply, "ok\n", 3)
		              && !strcmp(last, "rrpc line at " BACKUP " set setting host host/idle-off 600"),
		      "a page's line did not go to the machine chosen, or its answer did not come back");
	}
	{
		/* THE TYPED CLIENT on it, as a page makes one. */
		fzn_gui_rpc page;
		const char *rest = nullptr;
		size_t rest_len = 0;

		fzn_gui_rpc_init(&page, fzn_connect_view::ask, v.ask_ctx());
		CHECK(fzn_rpc_node(&page.c, "get", "identity", 8, &rest, &rest_len) == FZN_RPC_OK && rest_len >= 64
		              && !memcmp(rest, BACKUP, 64),
		      "a page's typed client was not answered by the machine chosen");
	}

	/* SWITCHED OFF, in this node's words; and the way back. */
	CHECK(!v.choose(PHONE) && !v.offers_to_let() && v.status().startsWith("a device 22222222 is not reached: "),
	      "a machine that did not answer was not told from one refusing");
	v.refresh();
	CHECK(v.chosen() == PHONE && box->currentIndex() == 2, "the machine chosen was lost when the list was read again");
	CHECK(v.choose(QString()) && changes == 3 && v.chosen().isEmpty(), "this machine could not be gone back to");
	CHECK(!v.choose("not a key") && v.chosen().isEmpty(), "a key that is none was chosen");
	off = true;
	v.refresh();
	CHECK(!v.answering() && v.status() == QStringLiteral("This machine's node did not answer."),
	      "this machine's own node silent was not said");
	off = false;
	v.refresh();

	/* LOGGING IN where none of this user's machines is. */
	CHECK(!v.log_in("FZL1:AAAA", "al", "") && !v.logging_in(), "a login without a password was begun");
	CHECK(!v.log_in("nonsense", "al", "horse") && v.status().startsWith("Not logged in: "),
	      "a code that is none was not said to be");
	visit = "asking";
	CHECK(v.log_in(" FZL1:AAAA ", "al", "a horse") && v.logging_in()
	              && !strcmp(last, "add visit FZL1:AAAA login:al a%20horse"),
	      "a login was not asked for as the node takes it");
	v.look_in();
	CHECK(v.logging_in() && v.status() == QStringLiteral("Logging in..."), "one under way was given up");
	visit = "refused";
	v.look_in();
	CHECK(!v.logging_in() && v.status() == QStringLiteral("That name and password are not let in there.")
	              && v.chosen().isEmpty(),
	      "a refusal was not said");
	visit = "silent";
	CHECK(v.log_in("FZL1:AAAA", "al", "a horse"), "a login could not be tried again");
	v.look_in();
	CHECK(v.status().startsWith("That machine did not answer: "), "a machine that is off was not said to be");
	visit = "in";
	changes = 0;
	CHECK(v.log_in("FZL1:AAAA", "al", "a horse"), "a third try was refused");
	v.look_in();
	CHECK(v.chosen() == SHOP && changes == 1 && v.answering() && v.offers_to_leave() && !v.offers_to_let()
	              && !v.asks_for_login() && box->currentText() == "192.0.2.9:29300, as al"
	              && v.status() == QStringLiteral("Configuring 192.0.2.9:29300, as al: what its owner lets you."),
	      "let in, the machine is not the one configured, or not said how far");
	shop_all = true;
	v.refresh();
	CHECK(v.chosen() == SHOP && v.status() == QStringLiteral("Configuring 192.0.2.9:29300, as al."),
	      "one who may do everything is told less");
	/* A SECOND MACHINE BESIDE IT, sec 1878: its code, shown while this one is chosen. */
	no_invites = true;
	CHECK(v.offers_beside() && !v.add_beside() && v.beside_code().isEmpty() && v.status().contains("not here"), "why there is no code is not said");
	no_invites = false;
	CHECK(v.add_beside() && v.beside_code() == "FZI1:ABCDEF", "no code to join the machine's place by");
	v.refresh();
	CHECK(v.beside_code() == "FZI1:ABCDEF", "a refresh took the code from under whoever types it");
	fzn_test_shot(&v, "connect_view_visiting");
	CHECK(v.leave() && v.chosen().isEmpty() && !v.offers_to_leave() && box->findData(SHOP) < 0,
	      "a machine left is still the one configured, or still listed");
	CHECK(!v.offers_beside() && !v.add_beside() && v.beside_code().isEmpty(), "its code is shown beside another machine");
	/* AS ONESELF, by this device's key. */
	visit = "refused";
	CHECK(v.log_in("FZL1:AAAA", "", "") && !strcmp(last, "add visit FZL1:AAAA key"), "oneself was asked for a password");
	v.look_in();
	CHECK(v.status() == QStringLiteral("You are not let in there without a name and a password."),
	      "refused as oneself, a password that was never given is blamed");
	visit = "in";
	CHECK(v.log_in("FZL1:AAAA", "", ""), "oneself could not try again");
	v.look_in();
	CHECK(v.chosen() == SHOP && box->currentText() == "192.0.2.9:29300, as yourself", "in as oneself is not said so");
	CHECK(v.leave(), "oneself could not leave");
	{
		const fzn_test_keyboard keyboard;
		Q_EMIT box->activated(box->count() - 1);
		CHECK(v.asks_for_login(), "Another machine did not ask for what it needs");
		CHECK(keyboard.field() == v.findChildren<QLineEdit *>().value(0), "asked for a code, a phone brought no keyboard");
	}
	fzn_test_shot(&v, "connect_view_login");

	/* WHERE THEY WERE LET IN BEFORE, sec 1845: listed, asked for the password
	 * alone, and called what they call it. */
	known = true;
	visit = "";
	v.refresh();
	CHECK(box->findText("192.0.2.9:29300, log in again...") == 3, "a machine logged in at before is not listed");
	Q_EMIT box->activated(3);
	{
		const auto fields = v.findChildren<QLineEdit *>();
		CHECK(v.asks_for_login() && fields.size() == 5 && fields[0]->isHidden() && fields[1]->text() == "al"
		              && fields[2]->text().isEmpty(),
		      "logging in again asks for the code, or not as who they were");
		v.call_it(QStringLiteral("the office"));
		fzn_test_shot(&v, "connect_view_again");
		visit = "in";
		shop_all = false;
		fields[2]->setText("a horse");
		Q_EMIT fields[2]->returnPressed();
	}
	CHECK(v.logging_in() && !strcmp(last, "add visit " SHOP " login:al a%20horse"), "logging in again did not go by its key");
	v.look_in();
	CHECK(v.chosen() == SHOP && box->currentText() == "the office, as al" && !strcmp(named, "the%20office"),
	      "what they call it was not kept, or not shown");
	/* OVER while a page is on it: asked for again, and nothing sent here instead. */
	visit = "";
	changes = 0;
	CHECK(fzn_connect_view::ask(v.ask_ctx(), "get setting host host/idle-off", reply, sizeof reply)
	              && !strncmp(reply, "error that visit is over", 24) && !v.asks_for_login(),
	      "a page is not told its login is over");
	{
		const fzn_test_keyboard keyboard;
		QCoreApplication::processEvents();
		CHECK(v.asks_for_login() && v.chosen() == SHOP && changes == 0
		              && v.findChildren<QLineEdit *>()[2]->text().isEmpty(),
		      "a login that ended is not asked for again where it was");
		CHECK(!keyboard.field(), "a login that ended by itself brought a phone's keyboard up unasked");
	}
	fzn_test_shot(&v, "connect_view_over");
	visit = "in";
	CHECK(v.log_in(SHOP, "al", "a horse"), "it could not be logged in at again");
	v.look_in();
	CHECK(v.chosen() == SHOP && changes == 1 && !v.asks_for_login() && box->currentText() == "the office, as al",
	      "in again, the pages are not told to read");
	/* OVER WHILE ANOTHER MACHINE IS BEING LOGGED IN AT, sec 2199: what is typed for
	 * that one stays, and this is said beside it. */
	{
		const auto fields = v.findChildren<QLineEdit *>();

		Q_EMIT box->activated(box->findText("Another machine..."));
		fields[0]->setText("FZL1:HALF");
		visit = "";
		(void)fzn_connect_view::ask(v.ask_ctx(), "get setting host host/idle-off", reply, sizeof reply);
		QCoreApplication::processEvents();
		CHECK(fields[0]->text() == "FZL1:HALF" && !fields[0]->isHidden() && v.status() == "Your login at the office is over.",
		      "another machine's form went for a login over elsewhere, or that was not said");
		visit = "in";
		CHECK(v.log_in(SHOP, "al", "a horse"), "fixture: in again");
		v.look_in();
	}
	/* SOMEBODY TYPING ELSEWHERE in the window goes on typing there, sec 2199. */
	{
		QWidget window;
		auto *col = new QVBoxLayout(&window);
		auto *line = new QLineEdit(&window);

		col->addWidget(&v);
		col->addWidget(line);
		window.show();
		window.activateWindow();
		line->setFocus();
		QCoreApplication::processEvents();
		CHECK(QApplication::focusWidget() == line && !v.asks_for_login(), "fixture: somebody types elsewhere");
		visit = "";
		(void)fzn_connect_view::ask(v.ask_ctx(), "get setting host host/idle-off", reply, sizeof reply);
		QCoreApplication::processEvents();
		CHECK(v.asks_for_login() && QApplication::focusWidget() == line, "a login over took the keys of somebody typing elsewhere");
		col->removeWidget(&v);
		v.setParent(nullptr);
		v.show();
		visit = "in";
		CHECK(v.log_in(SHOP, "al", "a horse"), "fixture: in again");
		v.look_in();
	}
	CHECK(v.leave() && box->findText("the office, log in again...") == 3, "left, it is no longer offered");
	visit = "silent";
	CHECK(v.again(SHOP) && v.log_in(SHOP, "al", "a horse"), "it could not be tried again");
	v.look_in();
	CHECK(v.status().contains("its code was changed"), "a machine whose code was changed is only said to be off");
	CHECK(v.forget() && !v.asks_for_login() && box->count() == 4 && !v.again(SHOP), "a machine forgotten is still listed");
	visit = "";
	Q_EMIT box->activated(box->count() - 1);
	CHECK(!v.findChildren<QLineEdit *>()[0]->isHidden() && v.findChildren<QLineEdit *>()[1]->text().isEmpty()
	              && v.findChildren<QLineEdit *>()[3]->text().isEmpty(),
	      "another machine is not asked its code, or is called what the last one is");
	/* THE ANSWER FOR THE LOGIN ASKED, sec 2024: another machine chosen while
	 * it waits, the answer landed on what was open then -- let in, the window
	 * went to that machine, away from the one chosen; refused, the words went
	 * to a form no longer shown. */
	allowed = true;
	visit = "asking";
	v.call_it(QStringLiteral("first"));
	CHECK(v.log_in("FZL1:AAAA", "al", "a horse") && v.logging_in(), "fixture: a login under way");
	Q_EMIT box->activated(box->findData(BACKUP));
	CHECK(v.chosen() == BACKUP && !v.asks_for_login(), "fixture: backup03 chosen meanwhile");
	visit = "in";
	v.look_in();
	CHECK(!v.logging_in() && v.chosen() == BACKUP && v.status().startsWith("Logged in at ")
	              && v.status().endsWith(" Choose it to configure it.") && box->findData(SHOP) >= 0,
	      "let in while another machine was chosen, the window went there, or did not say so");
	visit = "asking";
	Q_EMIT box->activated(box->count() - 1);
	CHECK(v.asks_for_login() && v.log_in("FZL1:AAAA", "al", "a horse"), "fixture: a second login under way");
	Q_EMIT box->activated(box->findData(BACKUP));
	visit = "refused";
	v.look_in();
	CHECK(!v.logging_in() && v.chosen() == BACKUP
	              && v.status() == QStringLiteral("At 192.0.2.9:29300: That name and password are not let in there."),
	      "a refusal for a login left behind was not said, naming where");
	visit = "";
	v.choose(BACKUP);
	fzn_test_shot(&v, "connect_view");
	if (failures) {
		fprintf(stderr, "connect_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("connect_view_test: all %d checks passed\n", checks);
	return 0;
}
