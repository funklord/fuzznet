/*
 * group_view_test -- one group's members, on a widget, sec 1143, against a
 * scripted node behind the ask callback: the members with this user as
 * "you" and the admins marked; the active contacts not in it offered, a
 * suspended one not; an admin adds, removes, proposes an admin and is told
 * how many have asked, and sets the earlier-lines setting; a member who is
 * no admin changes nothing and asks nothing; leaving; and silence.
 */

#include "../group_view.h"
#include "../group_code_view.h"
#include "../contrast.h"
#include "font_scale.h"
#include "shot.h"
#include "picture_node.h"

#include <QApplication>
#include <QLineEdit>
#include <QListWidget>
#include <QCheckBox>
#include <QComboBox>
#include <QAbstractItemView>
#include <QPushButton>
#include <QFile>
#include <QImage>
#include <QLabel>
#include <QTemporaryDir>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                     \
	do {                                                                                  \
		checks++;                                                                     \
		if (!(cond)) {                                                                \
			failures++;                                                           \
			fprintf(stderr, "  FAIL group_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                             \
	} while (0)

#define SELF "5e1f000000000000000000000000000000000000000000000000000000000000"
#define BOB "b0b0000000000000000000000000000000000000000000000000000000000001"
#define CAROL "ca40000000000000000000000000000000000000000000000000000000000002"
#define DAN "da40000000000000000000000000000000000000000000000000000000000003"
#define EVE "e7e0000000000000000000000000000000000000000000000000000000000004"
#define STRANGER "0570000000000000000000000000000000000000000000000000000000000005"
#define FAMILY "f0f0000000000000000000000000000000000000000000000000000000000009"
#define BOB_PHONE "b0b0f0e000000000000000000000000000000000000000000000000000000006"

/* THE GROUP AS THE NODE HOLDS IT: its member rows, whether this user is an
 * admin, its earlier-lines setting, and every set the view asked. */
static char members[512];
static int earlier = 1;
static char asked[1024];
static int silent;
/* WHAT BOB AND CAROL HOLD OF THIS HOST'S LINES, sec 1510. */
static int watered;
/* THE EARLIER-LINES SETTING UNREADABLE (sec 1540). */
static int earlier_away;
/* CONTACTS BEFORE AND AFTER THE FOUR, each " NAME,KEY" or empty (sec 1989). */
static char first[128], last[128];
/* BOB'S PHONE, SEC 2052: 0 the group lists no such host, 1 listed though bob took it
 * out, 2 taken out of the group. */
static int phone;
/* WHO THIS USER ASKED TO BE A CONTACT, sec 2266: a list asked reply, or none. */
static char asked_contact[200];
/* FAMILY GIVEN ANOTHER NAME, sec 2142: what it is called at the node. */
static char called[40] = "family";

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (silent)
		return 0;
	if (!strncmp(line, "add ", 4) || !strncmp(line, "remove ", 7) || !strncmp(line, "set ", 4)) {
		strncat(asked, line, sizeof asked - strlen(asked) - 2);
		strcat(asked, "\n");
	}
	if (!strncmp(line, "list asked", 10))
		return asked_contact[0] ? (size_t)snprintf(reply, cap, "%s\n", asked_contact) : (size_t)snprintf(reply, cap, "ok 0\n");
	if (!strcmp(line, "get identity"))
		return (size_t)snprintf(reply, cap, "ok " SELF " " SELF "\n");
	/* COUNTS (node/groups.c): this host wrote 5 lines; bob holds 5, dan 3. */
	if (watered && !strcmp(line, "get group family water 0"))
		return (size_t)snprintf(reply, cap, watered == 1 ? "ok 2 0 5 " BOB ",x,5,y " CAROL ",x,-,y\n"
		                                                 : "ok 2 0 5 " BOB ",x,5,y " DAN ",x,3,y\n");
	if (phone && !strcmp(line, "get group family host 0"))
		return (size_t)snprintf(reply, cap, "ok 2 0 " SELF "," SELF ",4,in bob," BOB_PHONE ",3,%s\n",
		                        phone == 3 ? "unsealable" : phone == 1 ? "taken-out" : "out");
	if (phone == 1 && !strcmp(line, "set group family host " BOB_PHONE " out")) {
		phone = 2;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "set group family name work"))
		return (size_t)snprintf(reply, cap, "error that name is taken\n");
	if (!strcmp(line, "set group family name Sunday%20walk")) {
		snprintf(called, sizeof called, "Sunday%%20walk");
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	{
		char of_it[80];

		snprintf(of_it, sizeof of_it, "get group %s member 0", called);
		if (!strcmp(line, of_it))
			return (size_t)snprintf(reply, cap, "ok %s\n", members);
		snprintf(of_it, sizeof of_it, "get group %s backfill", called);
		if (strcmp(called, "family") && !strcmp(line, of_it))
			return (size_t)snprintf(reply, cap, "ok %d\n", earlier);
		if (strcmp(called, "family") && !strncmp(line, "get group family ", 17))
			return (size_t)snprintf(reply, cap, "error no such group\n");
	}
	if (!strcmp(line, "list group 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 %s,3," FAMILY ",1\n", called);
	if (!strcmp(line, "list contact 0"))
		return (size_t)snprintf(reply, cap, "ok %d 0%s bob," BOB " carol," CAROL " dan," DAN " eve," EVE
		                                    ",suspended%s\n",
		                        4 + (first[0] ? 1 : 0) + (last[0] ? 1 : 0), first, last);
	if (earlier_away && !strcmp(line, "get group family backfill"))
		return (size_t)snprintf(reply, cap, "error the store refused\n");
	if (!strcmp(line, "get group family backfill"))
		return (size_t)snprintf(reply, cap, "ok %d\n", earlier);
	if (!strcmp(line, "add member family dan")) {
		snprintf(members, sizeof members, "4 0 *" SELF " *bob carol dan");
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "remove member family carol")) {
		snprintf(members, sizeof members, "3 0 *" SELF " *bob dan");
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "add admin family dan"))
		return (size_t)snprintf(reply, cap, "ok proposed 1 2\n");
	/* ONE WHO IS NO CONTACT, BY KEY (sec 1985). */
	if (!strcmp(line, "remove member family " STRANGER)) {
		snprintf(members, sizeof members, "3 0 *" SELF " *bob dan");
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "set group family backfill 0")) {
		earlier = 0;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	/* A SECOND GROUP, carol in it too (sec 2025). */
	if (!strcmp(line, "get group work member 0"))
		return (size_t)snprintf(reply, cap, "ok 3 0 *" SELF " *bob carol\n");
	if (!strcmp(line, "get group work backfill"))
		return (size_t)snprintf(reply, cap, "ok 1\n");
	if (!strcmp(line, "remove member work carol"))
		return (size_t)snprintf(reply, cap, "ok\n");
	if (!strcmp(line, "remove group family"))
		return (size_t)snprintf(reply, cap, "ok\n");
	return (size_t)snprintf(reply, cap, "error no such thing\n");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_group_view v(node, nullptr);

	CHECK(!v.refresh() && v.status() == "No group chosen.", "a view with no group asked for one");
	v.set_group("family");

	/* A MEMBER WHO IS NO ADMIN: shown, and changes nothing. */
	snprintf(members, sizeof members, "4 0 " SELF " *bob carol " STRANGER);
	CHECK(v.refresh() && v.members() == QStringList({ "you", "bob (admin)", "carol", "(not a contact) 0570000000000000" }),
	      "the members were not shown with this user as you, the admins marked, and one who is no contact by key");
	/* THE HOST'S BADGE (sec 1549): a member's place, said on its row,
	 * dimmed when stale; none on this user's own row. */
	v.set_badge([](const QString &name, bool *stale) {
		*stale = name == "carol";
		return name == "bob" ? QStringLiteral("2 km away") : name == "carol" ? QStringLiteral("seen 3 h ago") : QString();
	});
	{
		QListWidget *list = v.findChild<QListWidget *>();
		CHECK(v.refresh() && v.members().contains("bob (admin) -- 2 km away") && v.members().contains("carol -- seen 3 h ago")
		              && v.members().value(0) == "you" && list
		              && list->item(2)->foreground().color() != list->item(1)->foreground().color()
		              && fzn_contrast(list->item(2)->foreground().color(), v.palette().color(QPalette::Base)) >= FZN_CONTRAST_LEAST,
		      "a member's badge was not said on its row, or a stale one not dimmed, or dimmed past reading");
	}
	v.set_badge(nullptr);
	(void)v.refresh();
	/* HOW MANY, sec 1548. */
	{
		QListWidget *list = v.findChild<QListWidget *>();
		CHECK(list && list->accessibleName() == "Members (4)", "the roster did not say how many members");
	}
	CHECK(!v.may_change() && v.status() == "Only the group's admins change who is in it.",
	      "a member who is no admin was not told who changes the group");
	CHECK(!v.add_member("dan") && !v.remove_member(2) && !v.set_earlier(false) && !asked[0],
	      "a member who is no admin asked the node to change the group");

	/* WHAT CHANGED, TOLD THE HOST (sec 1545). */
	QStringList told;
	v.on_members_changed([&told](const QString &g) { told << "members " + g; });
	v.on_left([&told](const QString &g) { told << "left " + g; });
	/* AN ADMIN. */
	snprintf(members, sizeof members, "3 0 *" SELF " *bob carol");
	CHECK(v.refresh() && v.may_change() && v.members() == QStringList({ "you (admin)", "bob (admin)", "carol" }),
	      "an admin was not told it may change the group");
	CHECK(v.addable() == QStringList({ "dan" }),
	      "the contacts offered were not the active ones outside the group");
	/* THE CONTACT TO ADD, ITS LIST OPEN, sec 1989: a host's poll finding a
	 * contact more leaves the list open and pointing where it pointed,
	 * and fills it once closed. */
	{
		QComboBox *combo = nullptr;

		for (QComboBox *c : v.findChildren<QComboBox *>())
			if (c->accessibleName() == "Contact to add")
				combo = c;
		snprintf(last, sizeof last, " fay,%064d", 6);
		v.show();
		CHECK(v.refresh() && v.addable() == QStringList({ "dan", "fay" }) && combo, "fixture: dan and fay to add");
		if (combo) {
			combo->showPopup();
			app.processEvents();
			combo->view()->setCurrentIndex(combo->model()->index(1, 0));
		}
		snprintf(first, sizeof first, " ann,%064d", 7);
		const bool open = combo && combo->view()->isVisible();
		CHECK(open && v.refresh() && combo->view()->isVisible()
		              && combo->view()->currentIndex().data().toString() == "fay",
		      "a refresh closed the contacts' open list, or moved what it pointed at");
		if (combo)
			combo->hidePopup();
		CHECK(v.refresh() && v.addable() == QStringList({ "ann", "dan", "fay" }),
		      "once closed, the contacts to add were not read again");
		/* THE CONTACT CHOSEN GONE, sec 2199: Add is aimed at nobody, and not
		 * at whoever is first among the rest. */
		QPushButton *add = nullptr;

		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Add")
				add = b;
		if (combo && add) {
			combo->setCurrentText("fay");
			CHECK(v.refresh() && combo->currentText() == "fay" && add->isEnabled(), "a look let the contact chosen go");
			last[0] = '\0';
			asked[0] = '\0';
			CHECK(v.refresh() && combo->currentIndex() < 0 && !add->isEnabled(), "the contact chosen went, and Add was for another");
			add->click();
			CHECK(v.refresh() && combo->currentIndex() < 0 && !asked[0], "Add asked for somebody nobody chose");
			combo->setCurrentText("ann");
			CHECK(add->isEnabled(), "a contact chosen could not be added");
		}
		first[0] = last[0] = '\0';
		(void)v.refresh();
		v.hide();
	}
	CHECK(v.earlier(), "the earlier-lines setting was not read");
	CHECK(v.add_member("dan") && v.members().contains("dan") && v.status() == "Added dan.",
	      "a contact was not added");
	CHECK(!v.remove_member(0) && !v.remove_member(9), "this user or a row not there was removed");
	/* TAKING SOMEBODY OUT ASKED BY PRESSING AGAIN (sec 1720): the first
	 * press says to whom and sends nothing; the second removes. */
	{
		QListWidget *list = v.findChild<QListWidget *>();
		QPushButton *remove_button = nullptr, *admin_button = nullptr;
		for (QPushButton *b : v.findChildren<QPushButton *>()) {
			if (b->text() == "Remove")
				remove_button = b;
			if (b->text() == "Make admin")
				admin_button = b;
		}
		CHECK(list && remove_button && admin_button, "the member buttons were not found");
		list->setCurrentRow(2);
		admin_button->click();
		CHECK(!strstr(asked, "admin family") && v.status() == "Press Make admin again to make carol an admin of family.",
		      "Make admin acted on the first press, or did not say to whom");
		remove_button->click();
		CHECK(v.members().contains("carol") && !strstr(asked, "remove member")
		              && v.status() == "Press Remove again to take carol out of family; an admin can add them back.",
		      "Remove acted on the first press, or did not say to whom");
		fzn_test_shot(&v, "group_view_remove_asked");
		/* AND THE KEYBOARD ON IT stays there as the page is read again, sec 2450: it went on to
		 * the chooser under it, and Space there took nobody out. */
		v.show();
		v.activateWindow();
		remove_button->setFocus();
		CHECK(v.refresh(), "fixture: read again");
		QApplication::processEvents();
		CHECK(v.window()->focusWidget() == remove_button && remove_button->isEnabled(), "a refresh took the keyboard off Remove");
		list->setCurrentRow(-1);
		QApplication::processEvents();
		CHECK(!remove_button->isEnabled(), "Remove could be pressed with nobody chosen");
		list->setCurrentRow(2);
		remove_button->click();
		remove_button->click();
		CHECK(!v.members().contains("carol") && v.status() == "Removed carol.",
		      "a member was not removed on the second press");
	}
	/* ONE WHO IS NO CONTACT TAKEN OUT BY KEY, sec 1985: the row acted on, the
	 * key asked, and said by its first digits. */
	snprintf(members, sizeof members, "4 0 *" SELF " *bob dan " STRANGER);
	{
		QListWidget *list = v.findChild<QListWidget *>();
		QPushButton *remove_button = nullptr;
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Remove")
				remove_button = b;
		CHECK(v.refresh() && list && remove_button, "the roster with a stranger did not read");
		list->setCurrentRow(3);
		CHECK(remove_button->isEnabled(), "a member who is no contact could not be taken out");
		remove_button->click();
		CHECK(v.status() == "Press Remove again to take the member 0570000000000000 out of family; an admin can add them back.",
		      "the first press did not say whom, by key");
		remove_button->click();
		CHECK(strstr(asked, "remove member family " STRANGER "\n") && v.status() == "Removed the member 0570000000000000."
		              && !v.members().filter("0570").size(),
		      "a member who is no contact was not taken out by key");
	}
	CHECK(!v.set_admin(1, true), "an admin was made an admin again");
	CHECK(v.set_admin(2, true) && v.status() == "Asked: 1 of the 2 admins needed have asked so far.",
	      "a proposed admin was not said with how many have asked");
	CHECK(v.set_earlier(false) && !v.earlier() && earlier == 0, "the earlier-lines setting was not set");

	/* LEAVE ASKED BY PRESSING AGAIN (sec 1515): the first press leaves
	 * nothing. */
	{
		QPushButton *leave_button = nullptr;
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Leave group")
				leave_button = b;
		if (leave_button)
			leave_button->click();
		CHECK(leave_button && !v.members().isEmpty() && v.status().startsWith("Press Leave group again"),
		      "Leave acted on the first press, or did not say to press again");
	}
	CHECK(v.leave() && v.members().isEmpty() && v.status() == "You left family; it is forgotten here.",
	      "leaving was not said");
	CHECK(strstr(asked, "remove group family\n") != nullptr, "leaving did not ask the node");
	CHECK(told == QStringList({ "members family", "members family", "members family", "members family", "left family" }),
	      "the host was not told of the members changed and the group left, once each");

	v.set_group("family");
	/* THE ROSTER SAYS WHAT EACH HOLDS of this host's lines (sec 1510). */
	watered = 1;
	CHECK(v.refresh() && v.members().filter("bob").value(0).endsWith(" -- has all your lines")
	              && v.members().filter("dan").value(0).endsWith(" -- has said nothing yet"),
	      "the roster did not say what each member holds of this host's lines");
	watered = 2;
	CHECK(v.refresh() && v.members().filter("dan").value(0).endsWith(" -- has not all your lines yet"),
	      "a member holding some of this host's lines was not said to be behind");
	/* ANOTHER GROUP CHOSEN (sec 1552): the old rows gone at once, so a
	 * failed refresh leaves no stale names under the new title. */
	silent = 1;
	v.set_group("work");
	CHECK(!v.refresh() && v.members().isEmpty() && v.addable().isEmpty(),
	      "another group chosen kept the old group's members");
	silent = 0;
	v.set_group("family");
	(void)v.refresh();
	watered = 0;
	/* AN UNREADABLE EARLIER-LINES SETTING (sec 1540): the roster shown,
	 * the setting unoffered and said. */
	earlier_away = 1;
	{
		QCheckBox *box = v.findChild<QCheckBox *>();
		CHECK(v.refresh() && !v.members().isEmpty() && box && !box->isEnabled()
		              && v.status().startsWith("Whether members added later get the earlier lines could not be read"),
		      "an unreadable earlier-lines setting failed the roster, or was not said");
	}
	earlier_away = 0;
	/* AN ARMED PRESS KNOWS ITS GROUP, sec 2025: Remove pressed once for
	 * carol in family, then work chosen and carol in it, and one press
	 * took her out of work. */
	snprintf(members, sizeof members, "4 0 *" SELF " *bob carol dan");
	{
		QListWidget *list = v.findChild<QListWidget *>();
		QPushButton *remove_button = nullptr;
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Remove")
				remove_button = b;
		CHECK(v.refresh() && list && remove_button && list->count() == 4, "fixture: carol in family");
		if (list && remove_button) {
			list->setCurrentRow(2);
			remove_button->click();
		}
		CHECK(v.status() == "Press Remove again to take carol out of family; an admin can add them back.",
		      "fixture: Remove armed for carol in family");
		v.set_group("work");
		CHECK(v.refresh() && list && list->count() == 3 && v.members().filter("carol").size() == 1,
		      "fixture: carol in work");
		if (list && remove_button) {
			list->setCurrentRow(2);
			remove_button->click();
		}
		CHECK(!strstr(asked, "remove member work carol")
		              && v.status() == "Press Remove again to take carol out of work; an admin can add them back.",
		      "a press armed for carol in family took her out of work at one press");
		v.set_group("family");
		(void)v.refresh();
		/* Leave armed in family, a look at work and back: one press left. */
		QPushButton *leave_button = nullptr;
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Leave group")
				leave_button = b;
		if (leave_button)
			leave_button->click();
		v.set_group("work");
		(void)v.refresh();
		v.set_group("family");
		(void)v.refresh();
		asked[0] = '\0';
		if (leave_button)
			leave_button->click();
		CHECK(leave_button && !strstr(asked, "remove group family") && v.status().startsWith("Press Leave group again"),
		      "Leave armed in family before a look at work left family at one press");
	}
	/* A DEVICE BOB TOOK OUT, LISTED STILL (sec 2052): said to this user, an admin, with
	 * the one act that takes it out, asked by pressing again. */
	phone = 1;
	{
		QPushButton *take = nullptr;
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Take it out")
				take = b;
		CHECK(v.refresh() && v.taken_out() == QStringList({ "bob's device b0b0f0e000000000" }) && take
		              && !take->isHidden(),
		      "a device its person took out, listed still, was not said to an admin with a way to take it out");
		asked[0] = '\0';
		if (take)
			take->click();
		CHECK(!strstr(asked, "host") && v.status().startsWith("Press again to take bob's device b0b0f0e000000000 out"),
		      "a device was taken out of the group at one press, or the press did not say whose");
		if (take)
			take->click();
		CHECK(strstr(asked, "set group family host " BOB_PHONE " out\n") && phone == 2 && v.taken_out().isEmpty()
		              && take && take->isHidden()
		              && v.status() == "Took bob's device b0b0f0e000000000 out of family: it reads nothing said there from "
		                               "now on.",
		      "the second press did not take bob's device out of the group, or did not say so");
	}
	/* ONE NOTHING CAN BE SEALED TO, sec 2221: said, with nothing here to press. */
	phone = 3;
	{
		int told = 0, take = 0;
		(void)v.refresh();
		for (QLabel *l : v.findChildren<QLabel *>())
			told += !l->isHidden()
			        && l->text().startsWith("bob's device b0b0f0e000000000 can read nothing said here: the key it gave");
		for (QPushButton *b : v.findChildren<QPushButton *>())
			take += b->text() == "Take it out" && !b->isHidden();
		CHECK(told == 1 && !take, "a member's device that can read nothing is not said, or is offered to be taken out");
	}
	phone = 0;
	(void)v.refresh();
	/* RENAMED, sec 2142: an admin's button shows a line holding the name; a name
	 * another group has is refused in words, the line left; one taken is said,
	 * the host told, and the view goes on with it. A member who is no admin has
	 * the button dimmed. */
	{
		QPushButton *ask = nullptr, *give = nullptr;
		QLineEdit *line = nullptr;
		QStringList names;

		for (QPushButton *b : v.findChildren<QPushButton *>()) {
			if (b->text() == "Rename group...")
				ask = b;
			if (b->text() == "Rename")
				give = b;
		}
		for (QLineEdit *l : v.findChildren<QLineEdit *>())
			if (l->accessibleName() == "The group's new name")
				line = l;
		v.on_renamed([&names](const QString &from, const QString &to) { names << from + " > " + to; });
		snprintf(members, sizeof members, "3 0 " SELF " *bob carol");
		CHECK(v.refresh() && ask && give && line && !ask->isEnabled() && !v.rename("Sunday walk"),
		      "a member who is no admin was offered to rename the group, or did");
		snprintf(members, sizeof members, "3 0 *" SELF " *bob carol");
		(void)v.refresh();
		asked[0] = '\0';
		if (ask && give && line) {
			CHECK(ask->isEnabled() && give->isHidden() == false && line->parentWidget()->isHidden(),
			      "the line for a name was open unasked, or the button dimmed for an admin");
			ask->click();
			CHECK(!line->parentWidget()->isHidden() && line->text() == "family" && ask->isHidden(),
			      "the line for a name did not open holding the name it has");
			fzn_test_shot(&v, "group_view_rename");
			CHECK(fzn_test_past_phone(&v).isEmpty(), qPrintable("a group being named is wider than a phone with large letters: " + fzn_test_past_phone(&v)));
			line->setText("  ");
			give->click();
			CHECK(!asked[0] && v.status() == "Type the group's new name first.", "a blank name was asked for");
			line->setText("work");
			give->click();
			CHECK(v.status() == "family keeps its name: that name is taken" && !line->parentWidget()->isHidden() && names.isEmpty(),
			      "a name refused was not said, or the line for it closed");
			line->setText(" Sunday walk ");
			Q_EMIT line->returnPressed();
			CHECK(!strcmp(asked, "set group family name work\nset group family name Sunday%20walk\n")
			              && v.group() == "Sunday walk" && names == QStringList({ "family > Sunday walk" })
			              && v.members().size() == 3 && line->parentWidget()->isHidden() && !ask->isHidden()
			              && v.status() == "family is called Sunday walk now, for everyone in it.",
			      "the group renamed was not said, the host not told once, or its members not shown under the new name");
		}
		/* BY ANOTHER ADMIN meanwhile: found again by its id. */
		snprintf(called, sizeof called, "family");
		names.clear();
		CHECK(v.refresh() && v.group() == "family" && names == QStringList({ "Sunday walk > family" }) && v.members().size() == 3,
		      "a group renamed elsewhere was lost to the view rather than followed");
	}
	silent = 1;
	CHECK(!v.refresh() && v.status() == "The node did not answer." && v.group() == "family", "a silent node was not said so");

	/* A NARROW PANE CUTS NO BUTTON SHORT (fuzzypickles' walk: "No longer
	 * admin" given 78 px of the 96 it needs at 900x600): the member's
	 * three acts wrap rather than squeeze. */
	{
		QWidget pane;
		QStringList cut;

		v.setParent(&pane);
		for (QPushButton *b : v.findChildren<QPushButton *>())
			b->show();
		pane.resize(230, 600);
		pane.show();
		v.show();
		QApplication::processEvents();
		v.setGeometry(0, 0, 230, 600);
		QApplication::processEvents();
		CHECK(v.isVisible() && v.width() == 230, "fixture: the view in a pane 230 px wide");
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->isVisible() && b->width() < b->sizeHint().width())
				cut << b->text();
		CHECK(cut.isEmpty(), "a button was cut short in a narrow pane");
		if (!cut.isEmpty())
			fprintf(stderr, "  cut: %s\n", qPrintable(cut.join(QStringLiteral(", "))));
		pane.hide();
		v.setParent(nullptr);
	}
	/* NO WIDER THAN A 320 px SCREEN, sec 1503: a phone's cover screen. */
	CHECK(v.minimumSizeHint().width() <= 320, "the view is wider than a 320 px cover screen");
	fzn_test_shot(&v, "group_view");
	/* EACH MEMBER'S FACE on their row, this user's own beside "you", sec 2232, the rows left
	 * where they are. */
	{
		fzn_group_view w(node, nullptr);
		picture_node pictures;
		auto *list = w.findChild<QListWidget *>();
		const auto on_row = [&](int row) {
			const QImage i = list->item(row) ? list->item(row)->icon().pixmap(list->iconSize()).toImage() : QImage();

			return i.isNull() ? QColor() : i.pixelColor(i.width() * 3 / 4, i.height() / 2);
		};

		silent = 0;
		snprintf(called, sizeof called, "family");
		snprintf(members, sizeof members, "4 0 " SELF " *bob carol " STRANGER);
		pictures.add(QByteArray::fromHex(BOB), picture_bytes(QColor(0, 90, 0)));
		pictures.add(QByteArray(32, '\0'), picture_bytes(QColor(0, 0, 120)));
		w.answer_binary(picture_node::answer, &pictures);
		w.set_group("family");
		w.resize(320, 600);
		w.show();
		CHECK(w.refresh() && list->count() == 4 && on_row(1).isValid() && on_row(1) != QColor(0, 90, 0), "fixture: bob's initial");
		QListWidgetItem *const bob = list->item(1);
		CHECK(picture_until([&]() { return on_row(1) == QColor(0, 90, 0); }), "bob's picture did not come to his row in the group");
		CHECK(list->item(1) == bob, "a picture that came filled the members again under the hand");
		CHECK(on_row(0) == QColor(0, 0, 120), "this user's own picture is not beside \"you\"");
		CHECK(on_row(2).isValid() && on_row(3).isValid() && on_row(2) != on_row(3), "carol and one who is no contact have no face of their own");
		pictures.add(QByteArray::fromHex(BOB), picture_bytes(QColor(120, 0, 0)));
		w.picture_event("bob");
		CHECK(picture_until([&]() { return on_row(1) == QColor(120, 0, 0); }), "told of a change, his row kept the picture before it");
		CHECK(!pictures.on_window, "the pictures were asked for on the window's thread");
		fzn_test_shot(&w, "group_view_faces");
		/* THE GROUP'S OWN PICTURE, sec 2265: at its head for everybody, and an admin's to
		 * choose, made small and off the window's thread, and to take away. */
		{
			const QByteArray family = QByteArray::fromHex(FAMILY);
			auto *shown = w.findChild<QLabel *>("group_picture");
			QPushButton *choose = nullptr, *away = nullptr;
			QTemporaryDir dir;
			const QString file = dir.filePath("family.png");
			QFile out(file);

			for (QPushButton *b : w.findChildren<QPushButton *>()) {
				choose = b->text().endsWith("picture...") ? b : choose;
				away = b->text() == "Take the picture away" ? b : away;
			}
			CHECK(shown && choose && away && !shown->isVisible() && !choose->isVisible() && !away->isVisible()
			              && !w.picture_offered() && !w.set_picture(file) && !w.clear_picture(),
			      "one who is no admin is offered to choose the group's picture, or a group without one shows one");
			pictures.add(family, picture_bytes(QColor(0, 90, 90)));
			w.picture_event(QString());
			CHECK(picture_until([&]() { return !w.picture().isEmpty() && shown->isVisible(); }) && !choose->isVisible() && !away->isVisible()
			              && shown->accessibleName() == "The picture of family",
			      "a member does not see the group's picture, or is offered to change it");
			snprintf(members, sizeof members, "4 0 *" SELF " *bob carol " STRANGER);
			CHECK(w.refresh() && choose->isVisible() && away->isVisible() && choose->text() == "Choose another picture...",
			      "an admin is not offered to change the group's picture");
			CHECK(out.open(QIODevice::WriteOnly) && out.write(picture_bytes(QColor(0, 0, 120), 900)) > 0, "fixture: a picture's file");
			out.close();
			CHECK(w.set_picture(file) && !w.set_picture(file) && w.status().startsWith("The picture before it"), "one was not begun, or two at once");
			CHECK(picture_until([&]() { return w.status() == "family has the picture now, for everyone in it."
			                                   && QImage::fromData(w.picture()).size() == QSize(256, 256); })
			              && w.picture() == pictures.at(family) && !pictures.on_window,
			      "the picture chosen was not given to the node small, or on the window's thread");
			fzn_test_shot(&w, "group_view_picture");
			CHECK(w.minimumSizeHint().width() <= 320, "with its picture the group is wider than a phone's screen");
			pictures.refuses = true;
			CHECK(w.set_picture(file) && picture_until([&]() { return w.status() == "The picture of family was not kept: not kept here"; }),
			      "the node's refusal of a group's picture is not said");
			pictures.refuses = false;
			CHECK(w.clear_picture() && picture_until([&]() { return w.picture().isEmpty() && !shown->isVisible(); }) && !away->isVisible()
			              && pictures.at(family).isEmpty() && w.status() == "family has no picture now.",
			      "the group's picture was not taken away");
			pictures.refuses = false;

			/* PEOPLE LET IN BY A CODE, sec 2270: an admin's to offer. */
			{
				QPushButton *let = nullptr;
				char were[sizeof members];

				for (QPushButton *b : w.findChildren<QPushButton *>())
					let = b->text() == "Let people join by a code..." ? b : let;
				CHECK(let && let->isVisible() && !w.code_panel()->isVisible(), "an admin is not offered a code to let people in by");
				if (let)
					let->click();
				CHECK(w.code_panel()->isVisible() && w.code_panel()->group() == family && w.refresh() && w.code_panel()->isVisible(),
				      "the code is not shown, or a refresh put it away");
				CHECK(picture_until([&]() { return w.code_panel()->status().contains("too old"); }),
				      "a node of before is not said to be one");
				memcpy(were, members, sizeof were);
				snprintf(members, sizeof members, "3 0 " SELF " *bob carol");
				CHECK(w.refresh() && !w.code_panel()->isVisible() && let && !let->isVisible(), "one in charge of nothing is offered a code");
				memcpy(members, were, sizeof members);
				(void)w.refresh();
			}

			/* A MEMBER WHO IS NO CONTACT ASKED TO BE ONE, sec 2266. */
			QPushButton *offer = nullptr, *send = nullptr;
			QLineEdit *called_here = nullptr, *own_name = nullptr;
			QListWidget *rows = nullptr;
			for (QPushButton *b : w.findChildren<QPushButton *>()) {
				offer = b->text() == "Ask to be a contact..." ? b : offer;
				send = b->text() == "Ask" ? b : send;
			}
			for (QLineEdit *e : w.findChildren<QLineEdit *>()) {
				called_here = e->accessibleName() == "What you call them" ? e : called_here;
				own_name = e->accessibleName() == "Your name, as they read it" ? e : own_name;
			}
			for (QListWidget *l : w.findChildren<QListWidget *>())
				rows = l->accessibleName().startsWith("Members") ? l : rows;
			snprintf(members, sizeof members, "4 0 " SELF " *bob carol " STRANGER);
			CHECK(w.refresh() && offer && send && called_here && own_name && rows && rows->count() == 4, "fixture: the members and the lines");
			if (offer && send && called_here && own_name && rows && rows->count() == 4) {
				/* BY WHAT THEY CALL THEMSELVES, sec 2267, and not as a contact. */
				CHECK(rows->item(3)->text() == "(not a contact) 0570000000000000", "one who said no name is not known by their key");
				pictures.call(QByteArray::fromHex(STRANGER), "Zed Z");
				pictures.call(QByteArray(32, '\0'), "Ada L");
				w.picture_event("zed");
				CHECK(picture_until([&]() { return rows->item(3) && rows->item(3)->text() == "~Zed Z (not a contact)"; })
				              && rows->item(3)->toolTip().contains(STRANGER) && rows->item(1)->text().startsWith("bob"),
				      "what a stranger in the group calls themselves is not on their row");
				fzn_test_shot(&w, "group_view_called");
				rows->setCurrentRow(0);
				const bool oneself = offer->isVisible();
				rows->setCurrentRow(1);
				CHECK(!oneself && !offer->isVisible(), "oneself, or a contact, is offered to be asked to be a contact");
				rows->setCurrentRow(3);
				CHECK(offer->isVisible() && !send->isVisible(), "one who is no contact is not offered to be asked");
				/* AND BLOCKED, or no more, sec 2293. */
				if (auto *block = w.findChild<QPushButton *>("group_block")) {
					const QByteArray zed = QByteArray::fromHex(STRANGER);

					rows->setCurrentRow(1);
					CHECK(!block->isVisible(), "a contact is blocked where the contacts are, and is offered here");
					rows->setCurrentRow(3);
					CHECK(block->isVisible() && block->text() == "Block", "one who is no contact is not offered to be blocked");
					block->click();
					CHECK(pictures.blocked.isEmpty() && w.status().startsWith("Press Block again to block ~Zed Z"),
					      qPrintable("blocked at one press: " + w.status()));
					block->click();
					CHECK(picture_until([&]() { return block->text() == "Unblock"; }) && pictures.blocked.contains(zed)
					              && w.status() == "~Zed Z is blocked, on all your devices. They are not told.",
					      qPrintable("one blocked is said as " + w.status()));
					CHECK(rows->item(3)->text() == "~Zed Z (blocked)", qPrintable("a blocked member's row reads " + rows->item(3)->text()));
					fzn_test_shot(&w, "group_view_blocked");
					block->click();
					CHECK(picture_until([&]() { return block->text() == "Block"; }) && !pictures.blocked.contains(zed)
					              && rows->item(3)->text() == "~Zed Z (not a contact)",
					      "one blocked could not be let ask again");
				}
				offer->click();
				CHECK(called_here->isVisible() && !offer->isVisible(), "the names are not asked for");
				fzn_test_shot(&w, "group_view_ask_contact");
				CHECK(fzn_test_past_phone(&w).isEmpty(), qPrintable("a group is wider than a phone with large letters: " + fzn_test_past_phone(&w)));
				send->click();
				CHECK(w.status().startsWith("Say what you call them") && pictures.member_asked.isEmpty(), "one was asked under no name");
				called_here->setText("zed");
				CHECK(own_name->text() == "Ada L", "this user's own name is to be typed again");
				own_name->clear();
				send->click();
				CHECK(w.status().startsWith("Give your own name too") && pictures.member_asked.isEmpty(),
				      "one was asked by nobody: they read a key alone");
				own_name->setText("Ada L");
				CHECK(w.refresh() && called_here->isVisible() && called_here->text() == "zed" && rows->currentRow() == 3,
				      "a refresh put away what was being typed");
				pictures.refuses = true;
				send->click();
				CHECK(picture_until([&]() { return w.status() == "zed was not asked: not kept here"; }) && called_here->isVisible(),
				      "the node's refusal to ask a member is not said, or the names are gone");
				pictures.refuses = false;
				pictures.member_asked.clear();
				QString told;
				w.on_members_changed([&told](const QString &g) { told = g; });
				snprintf(members, sizeof members, "4 0 " SELF " *bob carol zed");
				snprintf(last, sizeof last, " zed," STRANGER);
				snprintf(asked_contact, sizeof asked_contact, "ok 1 " STRANGER ",4000000000");
				send->click();
				CHECK(picture_until([&]() { return w.status() == "Asked zed to be a contact; they answer from their requests."; })
				              && !called_here->isVisible() && !offer->isVisible() && told == "family",
				      "a member asked is not said to be, or the views beside are not told");
				CHECK(pictures.member_asked == family + QByteArray::fromHex(STRANGER) + QByteArray("\3zed\5Ada L"),
				      "the one asked, the group or the two names are not what was typed");
				CHECK(rows->item(3)->text() == "zed -- asked to be a contact", "one asked who has not answered reads as a contact");
			}
		}
	}
	if (failures) {
		fprintf(stderr, "gui group_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui group_view_test: all %d checks passed\n", checks);
	return 0;
}
