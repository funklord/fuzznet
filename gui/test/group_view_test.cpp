/*
 * group_view_test -- one group's members, on a widget, sec 1143, against a
 * scripted node behind the ask callback: the members with this user as
 * "you" and the admins marked; the active contacts not in it offered, a
 * suspended one not; an admin adds, removes, proposes an admin and is told
 * how many have asked, and sets the earlier-lines setting; a member who is
 * no admin changes nothing and asks nothing; leaving; and silence.
 */

#include "../group_view.h"
#include "../contrast.h"
#include "shot.h"

#include <QApplication>
#include <QListWidget>
#include <QCheckBox>
#include <QComboBox>
#include <QAbstractItemView>
#include <QPushButton>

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

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (silent)
		return 0;
	if (!strncmp(line, "add ", 4) || !strncmp(line, "remove ", 7) || !strncmp(line, "set ", 4)) {
		strncat(asked, line, sizeof asked - strlen(asked) - 2);
		strcat(asked, "\n");
	}
	if (!strcmp(line, "get identity"))
		return (size_t)snprintf(reply, cap, "ok " SELF " " SELF "\n");
	/* COUNTS (node/groups.c): this host wrote 5 lines; bob holds 5, dan 3. */
	if (watered && !strcmp(line, "get group family water 0"))
		return (size_t)snprintf(reply, cap, watered == 1 ? "ok 2 0 5 " BOB ",x,5,y " CAROL ",x,-,y\n"
		                                                 : "ok 2 0 5 " BOB ",x,5,y " DAN ",x,3,y\n");
	if (phone && !strcmp(line, "get group family host 0"))
		return (size_t)snprintf(reply, cap, "ok 2 0 " SELF "," SELF ",4,in bob," BOB_PHONE ",3,%s\n",
		                        phone == 1 ? "taken-out" : "out");
	if (phone == 1 && !strcmp(line, "set group family host " BOB_PHONE " out")) {
		phone = 2;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "get group family member 0"))
		return (size_t)snprintf(reply, cap, "ok %s\n", members);
	if (!strcmp(line, "list group 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 family,3," FAMILY ",1\n");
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
	phone = 0;
	silent = 1;
	CHECK(!v.refresh() && v.status() == "The node did not answer.", "a silent node was not said so");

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
	if (failures) {
		fprintf(stderr, "gui group_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui group_view_test: all %d checks passed\n", checks);
	return 0;
}
