/*
 * place_notice_test -- that this device keeps where it is, said on its own
 * screen, sec 2197, against a scripted node: nothing said and no room taken
 * while it keeps none; who turned it on, another device by its name, this one,
 * one unknown, or the program's own default; whom it is shared with, exactly
 * and roughly, the rest counted; one press to where it is stopped; standing
 * while the node does not answer, and gone when the position is kept no more.
 */
#include "../place_notice.h"
#include "shot.h"

#include <QApplication>
#include <QByteArray>
#include <QPushButton>
#include <QStringList>
#include <QVBoxLayout>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                       \
	do {                                                                                    \
		checks++;                                                                       \
		if (!(cond)) {                                                                  \
			failures++;                                                             \
			fprintf(stderr, "  FAIL place_notice_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                               \
	} while (0)

#define ME "aaaa000000000000000000000000000000000000000000000000000000000001"
#define ROOT "bbbb000000000000000000000000000000000000000000000000000000000002"
#define LAPTOP "dd04000000000000000000000000000000000000000000000000000000000004"
#define GONE "ee09000000000000000000000000000000000000000000000000000000000009"
#define Z "0000000000000000000000000000000000000000000000000000000000000000"

static int silent, kept = 1, shares_refused;
static const char *by = "ok host " LAPTOP " 0 1700000000", *granted = "0 0";

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	const char *said = "ok 0 0";

	(void)ctx;
	if (silent)
		return 0;
	if (!strcmp(line, "get location"))
		said = kept ? "ok 1 off 30 10 5 0 1700003500 platform" : "ok 0 off 30 10 5 0 0 -";
	else if (!strcmp(line, "get setting-by location/enabled"))
		said = by;
	else if (!strcmp(line, "get identity"))
		said = "ok " ME " " ROOT;
	else if (!strcmp(line, "list sibling 0"))
		said = "ok 1 0 " LAPTOP ",-,paired,9,laptop";
	else if (!strcmp(line, "get setting host=" LAPTOP " host/name"))
		said = "ok host laptop";
	else if (!strcmp(line, "list contact 0"))
		said = "ok 6 0 ana," Z " bo," Z " cy," Z " di," Z " el," Z " fay," Z ",suspended";
	else if (!strcmp(line, "list stream location granted 0"))
		return (size_t)snprintf(reply, cap, shares_refused ? "error the store refused\n" : "ok %s\n", granted);
	return (size_t)snprintf(reply, cap, "%s\n", said);
}

int main(int argc, char **argv)
{
	if (qEnvironmentVariableIsEmpty("QT_QPA_PLATFORM"))
		qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	QWidget page;
	auto *col = new QVBoxLayout(&page);
	auto *v = new fzn_place_notice(node, nullptr, &page);
	QString words;
	int opened = 0;

	col->addWidget(v);
	col->addStretch(1);
	page.resize(360, 640);
	page.show();

	kept = 0;
	CHECK(v->refresh() && !v->isVisible() && v->text().isEmpty(), "a device that keeps no position says something of it");
	kept = 1;
	CHECK(v->refresh() && v->isVisible() && v->text().startsWith("This device keeps a record of where it is. laptop turned that on, "),
	      qPrintable("kept, and by which device is not said: " + v->text()));
	CHECK(v->text().endsWith("Your other devices can ask for it, and nobody else."), "whom it is for was not said");
	CHECK(v->findChildren<QPushButton *>().size() == 1 && !v->findChild<QPushButton *>()->isVisible(),
	      "a button that leads nowhere is shown, or one that puts it away");
	v->on_open([&]() { opened++; });
	CHECK(v->findChild<QPushButton *>()->isVisible(), "there is no way to where it is stopped");
	v->findChild<QPushButton *>()->click();
	CHECK(opened == 1 && v->isVisible(), "one press did not lead to where it is stopped, or hid what is still so");

	granted = "2 0 ana,0 bo,1";
	CHECK(v->refresh() && v->text().contains("ana can see exactly where it is. bo can see roughly where it is."),
	      qPrintable("who sees it was not said: " + v->text()));
	fzn_test_shot(&page, "place_notice");
	/* THE EXACT ONES FIRST, three named, the rest counted, one suspended in neither. */
	granted = "6 0 ana,2 bo,1 cy,0 di,0 el,0 fay,0";
	CHECK(v->refresh() && v->text().contains("cy, di and el can see exactly") && v->text().contains("2 more can see it too")
	              && !v->text().contains("fay"),
	      qPrintable("many who see it: " + v->text()));
	shares_refused = 1;
	CHECK(v->refresh() && v->text().endsWith("Who can see it could not be read."), "unread, it says that nobody sees it");
	shares_refused = 0;
	granted = "0 0";

	by = "ok host " ME " 1 1700000000";
	CHECK(v->refresh() && v->text().contains("That was turned on here, "), "turned on here, and not said so");
	by = "ok host " GONE " 0 1700000000";
	CHECK(v->refresh() && v->text().contains("A device unknown to this one (ee090000) turned that on"), "one unknown was not said to be");
	by = "ok default";
	CHECK(v->refresh() && v->text().contains("This program does so until told not to."), "on by default, and not said so");
	/* A NODE FROM BEFORE cannot say who: that it is kept is said all the same. */
	by = "unsupported what?";
	CHECK(v->refresh() && v->isVisible() && !v->text().contains("turned"), "a node of before was given a setter");

	silent = 1;
	words = v->text();
	CHECK(!v->refresh() && v->isVisible() && v->text() == words, "the node away for a moment took it off the screen");
	CHECK(!fzn_place_notice_read(node, nullptr, &words) && words.isEmpty(), "no answer read as an answer");
	silent = 0;
	CHECK(fzn_place_notice_read(node, nullptr, &words) && words == v->text(), "a phone's own notice says another thing");
	kept = 0;
	CHECK(v->refresh() && !v->isVisible(), "stopped, and it says it is kept");
	CHECK(fzn_place_notice_read(node, nullptr, &words) && words.isEmpty(), "stopped, and a phone's notice stands");
	printf("place_notice_test: %d checks, %d failures\n", checks, failures);
	return failures != 0;
}
