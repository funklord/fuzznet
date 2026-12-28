/*
 * kept_view_test -- the lines a person keeps on a widget, sec 2185, against a scripted node
 * behind the ask callback: each said by who, where and when over its words, one the chat no
 * longer has said so; words found among them; one shown in its place, and one that has none
 * not; let go by its key, the only copy asked about twice; many laid out a part at a time;
 * and a node that does not answer.
 */

#include "../kept_view.h"
#include "shot.h"

#include <QApplication>
#include <QElapsedTimer>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QScrollBar>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                     \
	do {                                                                                  \
		checks++;                                                                     \
		if (!(cond)) {                                                                \
			failures++;                                                           \
			fprintf(stderr, "  FAIL kept_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                             \
	} while (0)

#define BOB "b0b0000000000000000000000000000000000000000000000000000000000001"
#define CREW "9d9d000000000000000000000000000000000000000000000000000000000002"
#define GONE "6060000000000000000000000000000000000000000000000000000000000003"
#define ID_A "11111111111111111111111111111111"
#define ID_B "22222222222222222222222222222222"
#define ID_C "33333333333333333333333333333333"
#define ID_D "44444444444444444444444444444444"
#define ID_E "55555555555555555555555555555555"

static int silent, many, let_a_go, let_c_go;
static char last[300];

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	size_t from = 0, used;

	(void)ctx;
	if (silent)
		return 0;
	if (sscanf(line, "list message kept %zu", &from) == 1 && many) {
		used = (size_t)snprintf(reply, cap, "ok %d %zu", many, from);
		for (; from < (size_t)many && used + 400u < cap; from++)
			used += (size_t)snprintf(reply + used, cap - used, " " BOB ",bob,%032zx,in,%zu,1700000000000,1,1,-,line%%20number%%20%zu",
			                         from, (size_t)many - from, from);
		return used + (size_t)snprintf(reply + used, cap - used, "\n");
	}
	if (!strcmp(line, "list message kept 0")) {
		used = (size_t)snprintf(reply, cap, "ok %d 0", 5 - let_a_go - let_c_go);
		if (!let_a_go)
			used += (size_t)snprintf(reply + used, cap - used, " " BOB ",bob," ID_A ",in,1700009000000,1700000000000,1,1,-,the%%20gate%%20code%%20is%%204711");
		used += (size_t)snprintf(reply + used, cap - used, " " CREW ",@our%%20crew," ID_B
		                         ",in,1700008000000,1700000100000,1,1,carol,fzn:reply/" ID_A "%%20meet%%20at%%20six");
		if (!let_c_go)
			used += (size_t)snprintf(reply + used, cap - used, " " CREW ",@our%%20crew," ID_C ",out,1700007000000,1700000200000,0,1,-,I%%20bring%%20bread");
		used += (size_t)snprintf(reply + used, cap - used, " " GONE ",-," ID_D ",in,1700006000000,1700000300000,0,1,-,an%%20old%%20recipe");
		return used + (size_t)snprintf(reply + used, cap - used, " " BOB ",bob," ID_E ",out,1700005000000,1700000400000,1,0,-,\n");
	}
	if (!strncmp(line, "set message ", 12)) {
		snprintf(last, sizeof last, "%s", line);
		let_a_go |= strstr(line, ID_A) != nullptr;
		let_c_go |= strstr(line, ID_C) != nullptr;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	return (size_t)snprintf(reply, cap, "error not scripted\n");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_kept_view view(node, nullptr);
	QString went;
	QByteArray went_key, went_id;

	view.on_open([&](const QString &conversation, const QByteArray &key, const QByteArray &id) {
		went = conversation;
		went_key = key;
		went_id = id;
	});
	CHECK(view.refresh() && view.rows().size() == 5 && view.status().isEmpty(), "the lines kept were not listed");
	const QStringList rows = view.rows();
	CHECK(rows.value(0).startsWith("bob, ") && rows.value(0).endsWith("\nthe gate code is 4711") && rows.value(1).startsWith("carol in our crew, ")
	              && rows.value(1).endsWith("\nmeet at six") && rows.value(2).startsWith("You in our crew, ")
	              && rows.value(2).endsWith("\nI bring bread\nNo longer in the chat.") && rows.value(3).startsWith("From a chat that is gone, ")
	              && rows.value(4).startsWith("You to bob, ") && rows.value(4).endsWith("\nIts words have not come to this device yet."),
	      "a line kept does not say who, where, what, or that its chat no longer has it");
	/* TO ITS PLACE, or said that it has none. */
	view.select(1);
	CHECK(view.open() && went == "@our crew" && went_key == QByteArray::fromHex(CREW) && went_id == QByteArray::fromHex(ID_B),
	      "a line kept did not lead to its place");
	went.clear();
	view.select(2);
	CHECK(!view.open() && went.isEmpty() && view.status().startsWith("The chat no longer has this line."), "a line with no place led somewhere");
	/* FOUND: every word, in what was said or who said it, whatever its case. */
	view.find("CAROL six");
	CHECK(view.rows().size() == 1 && view.rows()[0].startsWith("carol"), "words were not found among the lines kept");
	view.find("carol bread");
	CHECK(view.rows().isEmpty() && view.status() == "Nothing you keep has \"carol bread\" in it.", "a line with one of two words was found");
	view.find("bread");
	view.select(0);
	/* THE ONLY COPY is asked about first; one the chat has goes at once. */
	CHECK(!view.keep_no_more() && !last[0] && view.status().contains("your only copy"), "the only copy of a line went unasked");
	CHECK(view.keep_no_more() && !strcmp(last, "set message @" CREW " keep-no-more out " ID_C) && view.rows().isEmpty(),
	      "a line was not let go by its group's id");
	view.find("");
	view.select(0);
	CHECK(view.keep_no_more() && !strcmp(last, "set message " BOB " keep-no-more in " ID_A) && view.rows().size() == 3
	              && view.status() == "Kept no more. It is still in the chat.",
	      "a line the chat still has was not let go");
	/* CHOSEN STAYS CHOSEN over a refresh, by which line it is. */
	{
		auto *list = view.findChild<QListWidget *>();

		view.select(1);
		CHECK(view.refresh() && list && list->currentRow() == 1, "a refresh lost the line chosen");
		let_a_go = 0;
		CHECK(view.refresh() && list && list->currentRow() == 2, "a refresh with a line more chose another");
	}
	let_c_go = 0;
	(void)view.refresh();
	view.select(-1);
	CHECK(view.minimumSizeHint().width() <= 320, "the view is wider than a 320 px cover screen");
	fzn_test_shot(&view, "kept_view");
	/* THOUSANDS, a part at a time, and found past what is shown. */
	many = 5000;
	{
		QElapsedTimer t;

		t.start();
		CHECK(view.refresh() && view.rows().size() == FZN_KEPT_ROWS && view.show_more() && view.rows().size() == 2 * FZN_KEPT_ROWS,
		      "thousands kept were not laid out a part at a time");
		view.find("number 4999");
		CHECK(view.rows().size() == 1 && !view.show_more(), "a line past those shown was not found");
		if (getenv("FZN_KEPT_MS"))
			printf("5000 kept, read, laid out twice and searched: %lld ms\n", (long long)t.elapsed());
	}
	silent = 1;
	view.find("");
	CHECK(!view.refresh() && view.status() == "The node did not answer." && !view.rows().isEmpty(),
	      "a node that did not answer was not said, or emptied the list");
	if (failures) {
		fprintf(stderr, "kept_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("kept_view_test: all %d checks passed\n", checks);
	return 0;
}
