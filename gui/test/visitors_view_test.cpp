/* Who may log in to configure this machine, sec 1835, from a scripted node: the
 * door shut and opened, the code to give, who may do everything, who is in. */
#include "../visitors_view.h"
#include "../rules_view.h"
#include "shot.h"
#include "font_scale.h"

#include <qtkit/qtkit_sheet.h>

#include <QApplication>
#include <QClipboard>
#include <QLineEdit>
#include <QMimeData>
#include <QPushButton>
#include <QAbstractItemView>
#include <QCheckBox>
#include <QComboBox>
#include <QListWidget>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(ok, why) \
	do { \
		checks++; \
		if (!(ok)) { \
			failures++; \
			fprintf(stderr, "  FAIL visitors_view_test.cpp:%d: %s\n", __LINE__, why); \
		} \
	} while (0)

#define CODE "FZL1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

static char audience[32], admins[128], last[300], grants[128] = "login:bob=rx";
#define CARA "4444444444444444444444444444444444444444444444444444444444444444"

static char longs[128], dan_given[80], dan_password[16] = "none";
static int dan_password_silent;
static bool dan_in;
static char outside[80];
static const char *rules = "unsupported\n";
static bool bob_in = true, off, no_address, cara_in, another;
/* CONTACTS BESIDE CARA, each " NAME,KEY" or empty (sec 1989). */
static char abe[96], zed[96];

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (off)
		return 0;
	if (strncmp(line, "list ", 5) != 0 && strncmp(line, "get ", 4) != 0)
		snprintf(last, sizeof last, "%s", line);
	if (!strcmp(line, "list rule 0"))
		return (size_t)snprintf(reply, cap, "%s", rules);
	if (!strcmp(line, "get setting host visit/audience"))
		return (size_t)(audience[0] ? snprintf(reply, cap, "ok host %s\n", audience) : snprintf(reply, cap, "ok absent\n"));
	if (!strcmp(line, "get setting host visit/admin"))
		return (size_t)(admins[0] ? snprintf(reply, cap, "ok host %s\n", admins) : snprintf(reply, cap, "ok absent\n"));
	if (!strncmp(line, "set setting host visit/audience ", 32)) {
		if (strchr(line + 32, '%'))
			return (size_t)snprintf(reply, cap, "malformed an audience is 1 to 16 of a-z, 0-9 and -\n");
		snprintf(audience, sizeof audience, "%s", line + 32);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strncmp(line, "set setting host visit/admin ", 29)) {
		snprintf(admins, sizeof admins, "%s", line + 29);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "get setting host visit/permit/raid"))
		return (size_t)(grants[0] ? snprintf(reply, cap, "ok host %s\n", grants) : snprintf(reply, cap, "ok absent\n"));
	if (!strncmp(line, "set setting host visit/permit/raid ", 35)) {
		snprintf(grants, sizeof grants, "%s", line + 35);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "remove setting host visit/audience")) {
		audience[0] = '\0';
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "remove setting host visit/permit/raid")) {
		grants[0] = '\0';
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "remove setting host visit/admin")) {
		admins[0] = '\0';
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	/* WHERE THE CODE SAYS IT IS, sec 1850. */
	if (!strcmp(line, "get visit-where"))
		return (size_t)(outside[0] ? snprintf(reply, cap, "ok my.example.net 6280 outside\n")
		                           : snprintf(reply, cap, "ok 192.168.1.7 930 inside\n"));
	if (!strcmp(line, "get setting host visit/address"))
		return (size_t)(outside[0] ? snprintf(reply, cap, "ok host %s\n", outside) : snprintf(reply, cap, "ok absent\n"));
	if (!strncmp(line, "set setting host visit/address ", 31)) {
		if (!strstr(line, "%20"))
			return (size_t)snprintf(reply, cap, "malformed an address is HOST PORT\n");
		snprintf(outside, sizeof outside, "%s", line + 31);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "remove setting host visit/address")) {
		outside[0] = '\0';
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	/* DAN, let in by name, sec 1847. */
	if (!strcmp(line, "get login-password login:dan"))
		return (size_t)snprintf(reply, cap, "ok %s\n", dan_password);
	if (!strncmp(line, "set login-password login:dan ", 29)) {
		snprintf(dan_given, sizeof dan_given, "%s", line + 29);
		/* SET, AND NOT ANSWERED FOR (sec 2028). */
		if (dan_password_silent)
			return 0;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "set login config login:dan")) {
		dan_in = true;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "get setting host visit/permit/raidlong"))
		return (size_t)(longs[0] ? snprintf(reply, cap, "ok host %s\n", longs) : snprintf(reply, cap, "ok absent\n"));
	if (!strncmp(line, "set setting host visit/permit/raidlong ", 39)) {
		snprintf(longs, sizeof longs, "%s", line + 39);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "remove setting host visit/permit/raidlong")) {
		longs[0] = '\0';
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (dan_in && !strcmp(line, "list login config"))
		return (size_t)snprintf(reply, cap, "ok 0 1 0 login:dan,-\n");
	if (!strcmp(line, "list login config"))
		return (size_t)(cara_in ? snprintf(reply, cap, "ok 0 3 0 fuzznet:" CARA ",- login:alice,- login:bob,-\n")
		                        : snprintf(reply, cap, "ok 0 2 0 login:alice,- login:bob,-\n"));
	if (!strcmp(line, "list contact 0"))
		return (size_t)snprintf(reply, cap, "ok %d 0 cara," CARA "%s%s\n", 1 + (abe[0] ? 1 : 0) + (zed[0] ? 1 : 0), abe,
		                        zed);
	if (!strcmp(line, "set login config fuzznet:" CARA)) {
		cara_in = true;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strncmp(line, "list login ", 11))
		return (size_t)snprintf(reply, cap, "ok 0 0 0\n");
	if (!strcmp(line, "list visitor 0"))
		return (size_t)(bob_in ? snprintf(reply, cap, "ok 0 1 0 login:bob,kept,310,4\n") : snprintf(reply, cap, "ok 0 0 0\n"));
	if (!strcmp(line, "remove visitor login:bob")) {
		bob_in = false;
		return (size_t)snprintf(reply, cap, "ok 1\n");
	}
	if (!strcmp(line, "get visit-code"))
		return (size_t)(no_address ? snprintf(reply, cap, "error this host has no net/address to be found at\n")
		                           : snprintf(reply, cap, another ? "ok " CODE "BBBB\n" : "ok " CODE "\n"));
	if (!strcmp(line, "set visit-code new")) {
		another = true;
		return (size_t)snprintf(reply, cap, "ok " CODE "BBBB\n");
	}
	return (size_t)snprintf(reply, cap, "unsupported\n");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_visitors_view v(node, nullptr);
	auto *open = v.findChild<QCheckBox *>();

	CHECK(v.refresh() && !v.is_open() && open && !open->isChecked() && v.status().isEmpty(),
	      "a machine nobody may log in to is not shown so");
	/* OPEN BY A RULE of the estate's where its own switch is off: said, sec 1872. */
	CHECK(v.by_rule().isEmpty() && v.rules()->isHidden(), "a node of before the rules is said to have some");
	rules = "ok 0 1 0 01234567,look,everything,all,0,login:alice\n";
	CHECK(v.refresh() && !v.is_open() && v.by_rule().contains("open all the same") && !v.rules()->isHidden() && v.rules()->count() == 1,
	      "a door open by a rule is said to be shut");
	rules = "unsupported\n";
	open->click();
	CHECK(!strcmp(last, "set setting host visit/audience config") && v.is_open() && open->isChecked(),
	      "the switch did not open the door for config's logins");
	CHECK(v.code() == QStringLiteral(CODE), "the code to give is not shown");
	/* ITS BEGINNING SHOWN, a long code in a narrow line (sec 2045). */
	{
		QLineEdit *line = nullptr;

		for (QLineEdit *e : v.findChildren<QLineEdit *>())
			if (e->text() == QStringLiteral(CODE))
				line = e;
		CHECK(line && !line->hasFocus() && line->cursorPosition() == 0, "the code to give is shown by its end");
	}
	CHECK(v.logins() == (QStringList{ "[ ] alice", "[ ] bob" }), "those with a login are not listed, or one is ticked");
	CHECK(v.visitors() == QStringList{ "bob, in for 5 minute(s)" }, "who is in is not said");
	v.findChildren<QListWidget *>()[0]->item(0)->setCheckState(Qt::Checked);
	CHECK(!strcmp(last, "set setting host visit/admin login:alice") && v.logins()[0] == "[x] alice"
	              && v.status() == QStringLiteral("alice may do everything on this machine."),
	      "ticking alice did not let her do everything");
	CHECK(v.allow_all(1, true) && !strcmp(last, "set setting host visit/admin login:alice%20login:bob"),
	      "bob's tick lost alice's");
	snprintf(admins, sizeof admins, "login:alice%%20login:bob");
	/* AT A PHONE'S FONT SCALE 1.5, 412 px wide, nothing scrolls sideways
	 * (fuzzypickles' walk). */
	{
		QStringList wide;
		const int width = fzn_test_width_at_scale(&v, 1.5, 412, &wide);

		CHECK(width <= 412, "at font scale 1.5 the view is wider than a 412 px phone");
		if (width > 412)
			fprintf(stderr, "  %d px; alone wider: %s\n", width, qPrintable(wide.join(QStringLiteral(", "))));
	}
	fzn_test_shot(&v, "visitors_view");
	CHECK(v.allow_all(0, false) && !strcmp(last, "set setting host visit/admin login:bob"), "alice's was not taken alone");
	CHECK(v.allow_all(1, false) && !strcmp(last, "remove setting host visit/admin"), "nobody left is a setting of nothing");
	CHECK(v.put_out(0) && v.visitors().isEmpty() && v.status() == QStringLiteral("bob is out."), "bob was not put out");

	CHECK(!v.another_code() && !another && v.another_code() && v.code() == QStringLiteral(CODE "BBBB"),
	      "another code was made at one press, or is not the one shown");
	CHECK(v.where().startsWith("It says 192.168.1.7 930, which only your own network reaches."),
	      "a code of no use outside is not said to be");
	CHECK(!v.reached_at("my.example.net") && v.status().startsWith("an address is"), "an address with no port was taken");
	CHECK(v.reached_at(" my.example.net  6280 ") && !strcmp(outside, "my.example.net%206280")
	              && v.where().startsWith("It says my.example.net 6280. ") && v.status().contains("another now"),
	      "where people outside find this machine was not kept");
	CHECK(v.reached_at("") && !outside[0] && v.where().startsWith("It says 192.168.1.7"), "nor taken away again");
	CHECK(v.contacts() == QStringList{ "cara" }, "the contact without a login is not offered");
	/* THE CONTACT TO LET IN, ITS LIST OPEN, sec 1989: choosing from it
	 * lets that person in, so a host's poll finding a contact more leaves
	 * the list open and pointing where it pointed -- refilled, the row
	 * under the pointer was another's, and would have been let in. Listed
	 * by name: in the order of a hash of their keys, which differed from
	 * one run to the next, the rows moved whenever a contact came. */
	{
		QComboBox *combo = nullptr;

		for (QComboBox *c : v.findChildren<QComboBox *>())
			if (c->accessibleName() == "Let a contact in, with no password")
				combo = c;
		snprintf(abe, sizeof abe, " abe,%064d", 1111);
		v.show();
		(void)v.refresh();
		CHECK(v.contacts() == QStringList({ "abe", "cara" }) && combo, "fixture: abe and cara to let in");
		if (combo) {
			combo->showPopup();
			app.processEvents();
			combo->view()->setCurrentIndex(combo->model()->index(2, 0));
		}
		snprintf(zed, sizeof zed, " bea,%064d", 0);
		const bool open = combo && combo->view()->isVisible();
		(void)v.refresh();
		CHECK(open && combo->view()->isVisible() && combo->view()->currentIndex().data().toString() == "cara",
		      "a refresh closed the open list of contacts to let in, or moved another under the pointer");
		if (combo)
			combo->hidePopup();
		(void)v.refresh();
		CHECK(v.contacts() == QStringList({ "abe", "bea", "cara" }),
		      "once closed, the contacts to let in were not read again");
		abe[0] = zed[0] = '\0';
		(void)v.refresh();
		CHECK(v.contacts() == QStringList{ "cara" }, "fixture: cara alone again");
		/* AND WITH ITS CHOICES IN A SHEET, sec 2045, as fuzzypickles shows a
		 * combo box: its list is not shown then, and refilled under the
		 * sheet the row tapped was another's. */
		if (combo) {
			QWidget sheet(&v);

			sheet.show();
			qtkit_note_open_sheet(&sheet);
			snprintf(abe, sizeof abe, " abe,%064d", 1111);
			(void)v.refresh();
			CHECK(qtkit_open_sheet() == &sheet && v.contacts() == QStringList{ "cara" },
			      "the contacts to let in were refilled under the sheet choosing among them");
			sheet.hide();
			(void)v.refresh();
			CHECK(v.contacts() == QStringList({ "abe", "cara" }), "once the sheet went, the contacts were not read again");
			abe[0] = '\0';
			(void)v.refresh();
		}
		v.hide();
	}
	CHECK(v.let_contact(0) && !strcmp(last, "set login config fuzznet:" CARA) && v.contacts().isEmpty()
	              && v.logins()[0] == "[ ] cara" && v.status().startsWith("cara may log in from any device of theirs"),
	      "a contact was not let in by their key, or is not called by their name");

	/* ONE PROGRAM'S WINDOW, sec 1840. */
	{
		fzn_visitors_view arrays(node, nullptr);

		admins[0] = '\0';
		arrays.offer("raid", "the arrays");
		CHECK(arrays.refresh() && arrays.logins().contains("alice -- nothing") && arrays.logins().contains("bob -- look at the arrays"),
		      "what each may of the program offered is not shown");
		CHECK(arrays.allow(1, 2) && !strcmp(grants, "login:bob=rx%20login:alice=rwx") && arrays.logins().contains("alice -- change the arrays"),
		      "alice was not let change the arrays, or bob's look was lost");
		CHECK(arrays.allow(1, 3) && !strcmp(admins, "login:alice") && arrays.logins().contains("alice -- everything on this machine"),
		      "alice was not let do everything");
		fzn_test_shot(&arrays, "visitors_view_program");
		CHECK(arrays.allow(1, 0) && !admins[0] && !strcmp(grants, "login:bob=rx") && arrays.logins().contains("alice -- nothing"),
		      "told to do nothing, alice keeps something");
	}
	/* SOMEBODY LET IN BY NAME, where the program answers by two procedures. */
	{
		fzn_visitors_view arrays(node, nullptr);

		admins[0] = grants[0] = '\0';
		arrays.offer(QStringList{ "raid", "raidlong" }, "the arrays");
		CHECK(arrays.refresh() && !arrays.let_in("  ") && arrays.status().startsWith("Say who"), "nobody was let in");
		CHECK(arrays.let_in(" dan ") && dan_in && !strcmp(grants, "login:dan=rx") && !strcmp(longs, "login:dan=rx")
		              && arrays.logins() == QStringList{ "dan -- look at the arrays" },
		      "dan was not let look by every procedure of the program");
		CHECK(strlen(dan_given) == 23 && arrays.given().contains(QString::fromLatin1(dan_given)) && arrays.given().contains("Name: dan")
		              && arrays.given().contains(QStringLiteral(CODE)),
		      "what to give dan is not shown, or is not the password set");
		fzn_test_shot(&arrays, "visitors_view_let_in");
		CHECK(arrays.status() == QStringLiteral("dan may log in: look at the arrays. Choose them to change that."), "what dan may is not said");
		/* THE PASSWORD COPIED AS A SECRET, sec 2045: left on the clipboard as
		 * plain text it was pasted wherever came next and kept in a
		 * clipboard's history. */
		{
			QPushButton *give = nullptr;

			for (QPushButton *b : arrays.findChildren<QPushButton *>())
				if (b->text() == "Copy it for them" && b->isVisibleTo(&arrays))
					give = b;
			QGuiApplication::clipboard()->clear();
			if (give)
				give->click();
			const QMimeData *copied = QGuiApplication::clipboard()->mimeData();
			CHECK(give && copied && copied->text() == arrays.given()
			              && copied->data("x-kde-passwordManagerHint") == "secret",
			      "the password given was not copied, or not as a secret");
		}
		CHECK(arrays.allow(0, 2) && arrays.let_in("dan") && !strcmp(grants, "login:dan=rwx"), "let in again, dan may less");
		/* NO CODE TO GIVE, and the password made is not lost with it. */
		no_address = true;
		dan_given[0] = '\0';
		CHECK(arrays.let_in("dan") && strlen(dan_given) == 23 && arrays.given().contains(QString::fromLatin1(dan_given))
		              && arrays.status().contains("net/address"),
		      "with no address for a code, the password made is told to nobody");
		no_address = false;
		CHECK(arrays.allow(0, 2) && !strcmp(grants, "login:dan=rwx") && !strcmp(longs, "login:dan=rwx"), "dan may change by half");
		CHECK(arrays.allow(0, 0) && !strcmp(last, "remove setting host visit/permit/raidlong"), "dan keeps half of it");
		dan_given[0] = '\0';
		snprintf(dan_password, sizeof dan_password, "short");
		CHECK(arrays.let_in("dan") && !dan_given[0] && arrays.status().contains("15 characters"),
		      "a password no door takes was changed, or not said");
		snprintf(dan_password, sizeof dan_password, "kept");
		CHECK(arrays.let_in("dan") && !dan_given[0] && arrays.given().contains("the one you have"), "a good password was changed");
		/* NOT ANSWERED FOR, sec 2028: the password made and sent may be set, so it is
		 * shown and said to be, not wiped as one refused is. */
		snprintf(dan_password, sizeof dan_password, "none");
		dan_given[0] = '\0';
		dan_password_silent = 1;
		CHECK(!arrays.let_in("dan") && strlen(dan_given) == 23 && arrays.given().contains(QString::fromLatin1(dan_given))
		              && arrays.status().contains("may be set"),
		      "a password the node did not answer for was lost, or not said to be maybe set");
		dan_password_silent = 0;
		snprintf(dan_password, sizeof dan_password, "kept");
		dan_in = false;
	}
	CHECK(!v.open("two words") && v.is_open() && v.status().startsWith("an audience is"), "a word refused was not said to be");
	CHECK(v.open("shop") && v.logins().isEmpty(), "another word's logins are config's");
	fzn_test_shot(&v, "visitors_view_nobody");
	no_address = true;
	CHECK(v.refresh() && v.code().isEmpty() && v.status().contains("net/address"),
	      "a machine with no address shows a code, or not why not");
	open->click();
	CHECK(!strcmp(last, "remove setting host visit/audience") && !v.is_open()
	              && v.status().startsWith("Nobody may log in to configure this machine"),
	      "the switch did not shut the door");
	off = true;
	CHECK(!v.refresh() && v.status() == QStringLiteral("The node did not answer."), "a silent node was not said");
	if (failures) {
		fprintf(stderr, "visitors_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("visitors_view_test: all %d checks passed\n", checks);
	return 0;
}
