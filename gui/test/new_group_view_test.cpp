/*
 * new_group_view_test -- a new group with its members, sec 1508, against a
 * scripted node: nothing made without a name; made by its name, and its
 * contacts offered -- bob and carol tickable, eve (added from a prekey)
 * shown and refused, dan (suspended) not offered; bob and carol ticked and
 * added, carol refused by the node, both said; ready, opened as @NAME; and
 * skipping members; every line told the host; no wider than 320 px; a tap
 * on a name ticks it, and Add with none ticked is refused and said; a name
 * with a space typed and kept (sec 2017).
 */
#include "../new_group_view.h"
#include "../group_join_view.h"
#include "font_scale.h"
#include "shot.h"

#include <QApplication>
#include <QKeyEvent>
#include <QLineEdit>
#include <QListWidget>
#include <QMouseEvent>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                      \
	do {                                                                                   \
		checks++;                                                                      \
		if (!(cond)) {                                                                 \
			failures++;                                                            \
			fprintf(stderr, "  FAIL new_group_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                              \
	} while (0)

#define BOB "b0b0000000000000000000000000000000000000000000000000000000000001"
#define CAROL "ca20000000000000000000000000000000000000000000000000000000000002"
#define DAN "da40000000000000000000000000000000000000000000000000000000000003"

static char asked[1024];

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (!strncmp(line, "add group ", 10) || !strncmp(line, "add member ", 11)) {
		strncat(asked, line, sizeof asked - strlen(asked) - 2);
		strcat(asked, "\n");
		if (!strcmp(line, "add member gardeners carol"))
			return (size_t)snprintf(reply, cap, "error carol's host is not reachable\n");
		/* A GROUP MADE IS ANSWERED BY ITS ID. */
		if (!strncmp(line, "add group ", 10))
			return (size_t)snprintf(reply, cap, "ok %064d\n", 67);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "list contact 0"))
		return (size_t)snprintf(reply, cap, "ok 4 0 bob," BOB " carol," CAROL " eve,%064d dan," DAN ",suspended\n",
		                        0);
	return (size_t)snprintf(reply, cap, "error no such thing\n");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	QStringList told;
	QString opened;

	{
		fzn_new_group_view v(node, nullptr);
		v.on_notice([&told](const QString &line) { told << line; });
		v.on_open([&opened](const QString &to) { opened = to; });
		CHECK(v.step() == 1 && v.title() == "New group", "a new form did not start at the name");
		/* OR ONE JOINED BY A CODE, sec 2270. */
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Join one by a code...") {
				const bool before = v.join_panel()->isVisibleTo(&v);
				b->click();
				CHECK(!before && v.join_panel()->isVisibleTo(&v) && b->text() == "Put the code away",
				      "joining a group by a code is not offered with making one");
				b->click();
			}
		CHECK(!v.join_panel()->isVisibleTo(&v), "the code is not put away");
		CHECK(!v.create("  ") && !asked[0] && v.status() == "Name the group.", "a group of no name was asked for");
		/* NO NAME IS BOTH, sec 1513. */
		CHECK(!v.create("bob") && !asked[0] && v.status() == "A contact is already called bob; name the group otherwise.",
		      "a group was made with a contact's name");
		CHECK(v.create("gardeners") && strstr(asked, "add group gardeners") && v.step() == 2
		              && v.title() == "gardeners",
		      "the group was not made by its name, or the members not offered next");
		fzn_test_shot(&v, "new_group_view");
		CHECK(fzn_test_past_phone(&v).isEmpty(), qPrintable("making a group is wider than a phone with large letters: " + fzn_test_past_phone(&v)));
		/* WHO IS OFFERED: active contacts; a prekey one shown, not tickable. */
		CHECK(v.contacts() == QStringList({ "bob", "carol", "eve" }) && v.tickable("bob") && !v.tickable("eve"),
		      "the contacts offered were not the active ones, a prekey contact untickable");
		CHECK(!v.tick("eve", true) && v.status().startsWith("eve cannot be added: added from a prekey"),
		      "a prekey contact was ticked, or not said why not");
		CHECK(v.tick("bob", true) && v.tick("carol", true), "fixture: bob and carol ticked");
		/* ADDED IN ONE GO, a refusal said with its reason. */
		CHECK(!v.add_ticked() && strstr(asked, "add member gardeners bob") && strstr(asked, "add member gardeners carol")
		              && v.step() == 3 && v.summary().startsWith("gardeners is made, with you, bob.")
		              && v.summary().contains("Not added: carol -- carol's host is not reachable."),
		      "the members ticked were not added, or who was not and why not said");
		CHECK(v.open() && opened == "@gardeners", "the group made was not opened as @NAME");
		CHECK(told.contains("Made the group gardeners.") && told.last() == v.summary(),
		      "the lines said were not told the host");
		CHECK(v.minimumSizeHint().width() <= 320, "the view is wider than a 320 px cover screen");
	}
	/* MEMBERS SKIPPED: made, with this user alone in it. */
	{
		fzn_new_group_view v(node, nullptr);
		asked[0] = '\0';
		CHECK(v.create("solo"), "fixture: solo made");
		v.skip();
		CHECK(v.step() == 3 && v.summary() == "solo is made, with you alone in it for now."
		              && !strstr(asked, "add member"),
		      "skipping the members did not make the group with this user alone");
	}
	/* A NAME AS A PERSON TYPES IT, sec 2017: "Our family", typed key by
	 * key into the name and sent by Enter, is made, kept as typed, and
	 * carried to the node as one escaped word -- where it was refused as
	 * letters, digits and _ only (fuzzypickles' walk, item 13). */
	{
		fzn_new_group_view v(node, nullptr);
		asked[0] = '\0';
		v.show();
		app.processEvents();
		auto *name = v.findChild<QLineEdit *>();
		if (name) {
			name->setFocus();
			for (const QChar ch : QStringLiteral("Our family")) {
				QKeyEvent down(QEvent::KeyPress, 0, Qt::NoModifier, QString(ch));
				QApplication::sendEvent(name, &down);
			}
			QKeyEvent enter(QEvent::KeyPress, Qt::Key_Return, Qt::NoModifier);
			QApplication::sendEvent(name, &enter);
			app.processEvents();
		}
		CHECK(name && name->text() == "Our family", "Our family could not be typed into the name");
		CHECK(strstr(asked, "add group Our%20family\n") && v.step() == 2 && v.title() == "Our family"
		              && v.status() == "Made the group Our family.",
		      "a group typed as Our family was not made, kept as typed, or carried as one word");
		v.hide();
	}
	/* A TAP ON A NAME TICKS IT, and Add with none ticked is said
	 * (fuzzypickles' walk, 20261224T0251Z): a tap chose the row and left
	 * it unticked, and Add then made the group with nobody, unsaid. */
	{
		fzn_new_group_view v(node, nullptr);
		asked[0] = '\0';
		CHECK(v.create("tapped"), "fixture: tapped made");
		v.resize(320, 600);
		v.show();
		app.processEvents();
		CHECK(!v.add_ticked() && v.step() == 2 && !strstr(asked, "add member")
		              && v.status().startsWith("No one is ticked."),
		      "Add with no one ticked made the group, or did not say so");
		auto *list = v.findChild<QListWidget *>();
		QListWidgetItem *bob = list ? list->item(0) : nullptr;
		const auto tap = [&]() {
			const QRect r = list->visualItemRect(bob);
			const QPoint at(r.right() - 4, r.center().y());
			QMouseEvent down(QEvent::MouseButtonPress, at, list->viewport()->mapToGlobal(at), Qt::LeftButton,
			                 Qt::LeftButton, Qt::NoModifier);
			QMouseEvent up(QEvent::MouseButtonRelease, at, list->viewport()->mapToGlobal(at), Qt::LeftButton,
			               Qt::NoButton, Qt::NoModifier);
			QApplication::sendEvent(list->viewport(), &down);
			QApplication::sendEvent(list->viewport(), &up);
			app.processEvents();
		};
		if (bob)
			tap();
		CHECK(bob && bob->text() == "bob" && bob->checkState() == Qt::Checked, "a tap on a name did not tick it");
		if (bob)
			tap();
		CHECK(bob && bob->checkState() == Qt::Unchecked, "a second tap on a name did not untick it");
		if (bob)
			tap();
		CHECK(v.add_ticked() && v.step() == 3 && strstr(asked, "add member tapped bob"),
		      "the one tapped was not added");
		v.hide();
	}

	CHECK(0, "deliberate");
	failures--;
	if (failures) {
		fprintf(stderr, "gui new_group_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui new_group_view_test: all %d checks passed\n", checks);
	return 0;
}
