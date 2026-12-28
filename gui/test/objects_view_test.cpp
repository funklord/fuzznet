/*
 * objects_view_test -- the named objects on a widget, sec 1102, against a
 * scripted node behind the ask callback a host hands in: the rows read
 * through the typed client, a value chosen from the words an object allows
 * or typed where it takes any, a held set said so, a refusal in the node's
 * words, and a node that does not answer.
 */

#include "../objects_view.h"
#include "shot.h"

#include <QFormLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QApplication>
#include <QComboBox>
#include <QTableWidget>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                      \
	do {                                                                                   \
		checks++;                                                                      \
		if (!(cond)) {                                                                 \
			failures++;                                                            \
			fprintf(stderr, "  FAIL objects_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                              \
	} while (0)

#define KEY "aa00000000000000000000000000000000000000000000000000000000000001"
#define SELF "bb00000000000000000000000000000000000000000000000000000000000002"
#define USER "cc00000000000000000000000000000000000000000000000000000000000003"
/* Who set the lamp, and whether the estate's devices are known (sec 1722). */
static const char *lamp_by = KEY;
static int siblings_known = 1;

/* THE NODE: what it holds, what it says to a set, and whether it answers. */
static char lamp[16] = "off";
static const char *set_reply = "ok";
static int silent;
/* THE LAMP DIMS TOO, a word added to it (sec 2025). */
static int lamp_dims;
/* AN OBJECT LISTED BEFORE THE LAMP, and the lamp taken away (sec 2176). */
static int door_first, lamp_gone;
static char last_set[128];
static char last_change[128]; /* the last add or remove asked */
static const char *change_reply = "ok";

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (silent)
		return 0;
	if (strcmp(line, "list object 0") == 0 && door_first)
		return (size_t)snprintf(reply, cap, "ok 0 3 0 door,-,-,-,* lamp,%s,1700000000000,%s,on|off note,-,-,-,*\n",
		                        lamp, lamp_by);
	if (strcmp(line, "list object 0") == 0 && lamp_gone)
		return (size_t)snprintf(reply, cap, "ok 0 1 0 note,-,-,-,*\n");
	if (strcmp(line, "list object 0") == 0)
		return (size_t)snprintf(reply, cap, "ok 0 2 0 lamp,%s,1700000000000,%s,%s note,-,-,-,*\n", lamp,
		                        lamp_by, lamp_dims ? "on|dim|off" : "on|off");
	if (strcmp(line, "get identity") == 0)
		return (size_t)snprintf(reply, cap, "ok " SELF " " USER "\n");
	if (strcmp(line, "list sibling 0") == 0)
		return (size_t)snprintf(reply, cap, siblings_known ? "ok 1 0 " KEY ",-,1,0,laptop\n" : "unsupported\n");
	if (strncmp(line, "set object ", 11) == 0) {
		snprintf(last_set, sizeof last_set, "%s", line + 11);
		if (strcmp(set_reply, "ok") == 0 && strncmp(line + 11, "lamp ", 5) == 0)
			snprintf(lamp, sizeof lamp, "%s", line + 16);
		return (size_t)snprintf(reply, cap, "%s\n", set_reply);
	}
	if (strncmp(line, "add object ", 11) == 0 || strncmp(line, "remove object ", 14) == 0) {
		snprintf(last_change, sizeof last_change, "%s", line);
		return (size_t)snprintf(reply, cap, "%s\n", change_reply);
	}
	return (size_t)snprintf(reply, cap, "unsupported\n");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_objects_view v(node, nullptr);

	CHECK(v.refresh() && v.rows() == QStringList({ "lamp=off", "note=(not set)" }),
	      "the objects were not listed with their values");
	/* WHO SET IT AND WHAT IT ALLOWS, IN WORDS (sec 1722): a device of the
	 * estate by its name, this device as such, a host not known by its
	 * key's first bytes; on or off, any word; when, on the setter's cell. */
	{
		QTableWidget *table = v.findChild<QTableWidget *>();
		CHECK(table && table->item(0, 2)->text() == "laptop" && table->item(0, 3)->text() == "on, off"
		              && table->item(1, 3)->text() == "any word" && table->item(1, 2)->text().isEmpty()
		              && table->item(0, 2)->toolTip().startsWith("Set "),
		      "the setter, its time or what an object allows was not said in words");
		lamp_by = SELF;
		CHECK(v.refresh() && table->item(0, 2)->text() == "this device", "this device's set was not said so");
		lamp_by = KEY;
		siblings_known = 0;
		CHECK(v.refresh() && table->item(0, 2)->text() == "a host aa000000",
		      "a setter not known was not said by its key's first bytes");
		siblings_known = 1;
		CHECK(v.refresh() && table->item(0, 2)->text() == "laptop", "the setter's name did not come back");
	}

	/* THE ONE CHOSEN AND NO OTHER, a table being filled in place (sec 2176):
	 * one come above it left its old row chosen beside it, and one gone left
	 * the object that had come to its row chosen for it. */
	{
		QTableWidget *table = v.findChild<QTableWidget *>();
		const auto chosen = [table]() {
			QStringList names;
			for (const QModelIndex &row : table->selectionModel()->selectedRows())
				names << row.data().toString();
			return names;
		};
		int told = 0;

		v.select(0);
		const QMetaObject::Connection watch =
		        QObject::connect(table, &QTableWidget::itemSelectionChanged, [&told]() { told++; });
		CHECK(v.refresh() && chosen() == QStringList({ "lamp" }) && !told,
		      "a refresh with nothing moved told of the same row again");
		QObject::disconnect(watch);
		door_first = 1;
		CHECK(v.refresh() && chosen() == QStringList({ "lamp" }) && table->currentRow() == 1
		              && v.offered() == QStringList({ "on", "off" }),
		      "an object come above the one chosen left another chosen, or two");
		door_first = 0;
		(void)v.refresh();
		lamp_gone = 1;
		CHECK(v.refresh() && chosen().isEmpty() && table->currentRow() < 0 && v.offered().isEmpty(),
		      "the object chosen gone, the one at its row was chosen for it");
		lamp_gone = 0;
		(void)v.refresh();
	}

	/* A LAMP OFFERS ITS WORDS; a set goes as typed and reads back. */
	v.select(0);
	CHECK(v.offered() == QStringList({ "on", "off" }), "the lamp did not offer on and off");
	v.choose("on");
	CHECK(v.set() && strcmp(last_set, "lamp on") == 0 && v.rows().value(0) == "lamp=on",
	      "the lamp was not set on, or did not read back");

	/* A NOTE TAKES ANY WORD, typed. */
	v.select(1);
	CHECK(v.offered().isEmpty(), "an object taking any word offered a list");
	v.choose("hello");
	CHECK(v.set() && strcmp(last_set, "note hello") == 0, "a typed value was not sent");

	/* THE VALUE CHOSEN KEPT ACROSS A REFRESH, sec 2025: the chooser made
	 * again put its first word back, and Set sent "on" for "off"; a word
	 * half typed went too. */
	v.select(0);
	v.choose("off");
	{
		int moved = 0;
		QComboBox *values = nullptr;
		for (QComboBox *c : v.findChildren<QComboBox *>())
			if (c->accessibleName() == "The chosen object's new value")
				values = c;
		const QMetaObject::Connection watch =
		        values ? QObject::connect(values, QOverload<int>::of(&QComboBox::currentIndexChanged),
		                                  [&moved](int) { moved++; })
		               : QMetaObject::Connection();
		CHECK(values && v.refresh() && !moved, "a refresh with the same object and words made the value chooser again");
		QObject::disconnect(watch);
	}
	CHECK(v.refresh() && v.set() && strcmp(last_set, "lamp off") == 0,
	      "a refresh put the lamp's first word back over the one chosen, and Set sent it");
	/* NEW WORDS FOR IT: the chooser made again, the word chosen kept. */
	v.choose("off");
	lamp_dims = 1;
	last_set[0] = '\0';
	CHECK(v.refresh() && v.offered() == QStringList({ "on", "dim", "off" }) && v.set() && strcmp(last_set, "lamp off") == 0,
	      "new words for the lamp put its first word back over the one chosen");
	lamp_dims = 0;
	(void)v.refresh();
	v.select(1);
	v.choose("draft");
	CHECK(v.refresh() && v.set() && strcmp(last_set, "note draft") == 0, "a refresh took away the word being typed");
	v.select(0);
	v.choose("on");
	CHECK(v.set() && strcmp(last_set, "lamp on") == 0, "fixture: the lamp on again");

	/* HELD: taken, written a moment later, and said so. */
	set_reply = "ok held";
	v.select(0);
	v.choose("off");
	CHECK(v.set() && v.status().contains("being set") && v.rows().value(0) == "lamp=off",
	      "a held set was not said to be on its way");

	/* A REFUSAL IN THE NODE'S WORDS. */
	set_reply = "denied only an estate admin may set that";
	v.select(0);
	v.choose("on");
	CHECK(!v.set() && v.status() == "only an estate admin may set that",
	      "a refusal was not said in the node's words");

	/* AN OBJECT ADDED with its words, or for any word; THE CHOSEN ONE REMOVED
	 * (sec 1104, fuzzypickles' page's other two uses). */
	/* THE VALUES FIELD LABELLED, sec 1808: not only by a placeholder. */
	{
		QLineEdit *words = nullptr;
		for (QLineEdit *e : v.findChildren<QLineEdit *>())
			words = e->accessibleName() == QLatin1String("The values a new object may take") ? e : words;
		QFormLayout *form = v.findChild<QFormLayout *>();
		bool labelled = false;
		for (int r = 0; form && words && r < form->rowCount(); r++) {
			QLayoutItem *l = form->itemAt(r, QFormLayout::LabelRole);
			QLayoutItem *f = form->itemAt(r, QFormLayout::FieldRole);
			auto *lab = l ? qobject_cast<QLabel *>(l->widget()) : nullptr;
			if (lab && lab->text() == QLatin1String("May be") && f && f->layout()
			    && f->layout()->indexOf(words) >= 0)
				labelled = true;
		}
		CHECK(labelled, "the new object's values were not labelled beside their field");
	}
	v.name_new("door", "open shut");
	CHECK(v.add() && !strcmp(last_change, "add object door open shut") && v.status() == "door added.",
	      "an object was not added with its words");
	v.name_new("memo", "");
	CHECK(v.add() && !strcmp(last_change, "add object memo"), "an object for any word sent words");
	v.name_new("", "on off");
	last_change[0] = '\0';
	CHECK(!v.add() && !last_change[0], "an object with no name was asked for");
	v.select(1);
	/* REMOVING ASKED BY PRESSING AGAIN (sec 1720): the first press says
	 * it goes from every host and asks nothing; the second removes. */
	{
		QPushButton *remove_button = nullptr;
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Remove")
				remove_button = b;
		last_change[0] = '\0';
		if (remove_button)
			remove_button->click();
		CHECK(remove_button && !last_change[0]
		              && v.status() == "Press Remove again to remove note from every host; its value goes with it.",
		      "Remove acted on the first press, or did not say what goes");
		fzn_test_shot(&v, "objects_view_remove_asked");
		if (remove_button)
			remove_button->click();
		CHECK(!strcmp(last_change, "remove object note"), "the chosen object was not removed on the second press");
	}
	v.select(1);
	CHECK(v.remove() && !strcmp(last_change, "remove object note"), "the chosen object was not removed");
	change_reply = "denied only an estate admin may remove that";
	v.select(0);
	CHECK(!v.remove() && v.status() == "only an estate admin may remove that",
	      "a refused remove was not said in the node's words");

	/* NOTHING ANSWERING, which is not "no objects". */
	fzn_test_shot(&v, "objects_view");
	silent = 1;
	CHECK(!v.refresh() && v.status() == "The node did not answer.",
	      "a silent node was not said to be silent");

	/* NO WIDER THAN A 320 px SCREEN, sec 1503: a phone's cover screen. */
	CHECK(v.minimumSizeHint().width() <= 320, "the view is wider than a 320 px cover screen");
	CHECK(0, "deliberate");
	failures--;
	/* ON A PHONE'S WIDTH (sec 1705): an object and its value alone. */
	{
		QTableWidget *t = v.findChild<QTableWidget *>();

		v.set_narrow(true);
		CHECK(t && !t->isColumnHidden(0) && !t->isColumnHidden(1) && t->isColumnHidden(2) && t->isColumnHidden(3),
		      "on a phone's width the objects kept who set them and what they allow");
		v.set_narrow(false);
		CHECK(t && !t->isColumnHidden(2), "back on a wide screen who set it stayed hidden");
		CHECK(t && t->horizontalHeader()->sectionResizeMode(2) == QHeaderView::ResizeToContents,
		      "who set an object was cut to its column's default width");
	}
	if (failures) {
		fprintf(stderr, "gui objects_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui objects_view_test: all %d checks passed\n", checks);
	return 0;
}
