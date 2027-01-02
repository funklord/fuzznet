/*
 * search_view_test -- the one search on a widget, sec 1293, against a
 * scripted node behind the ask callback: a search asked of two hosts, the
 * page read as they answer and said partial until both have; the next
 * page asked after the last hit; a search with a contact asked by name; a
 * hit opened; and a node that does not answer.
 */

#include "../search_view.h"
#include "find_keys.h"
#include "shot.h"
#include "../combo.h"

#include <QApplication>
#include <QComboBox>
#include <QHeaderView>
#include <QTableWidget>
#include <QLineEdit>
#include <QPushButton>

#include <stdio.h>
#include <string.h>
#include <QAbstractItemView>
#include <functional>

/* A ROW CHOSEN STAYS CHOSEN ACROSS A REFRESH (sec 1488): the list named
 * `name`, its row `row` chosen, `again` run as a host's poll would, and
 * the same row's text still the one chosen. */
static bool kept_row(QWidget *v, const QString &name, int row, const std::function<bool()> &again)
{
	for (QAbstractItemView *w : v->findChildren<QAbstractItemView *>())
		if (w->accessibleName() == name) {
			const QModelIndex at = w->model()->index(row, 0);
			const QString was = at.data().toString();
			w->setCurrentIndex(at);
			if (was.isEmpty() || !again())
				return false;
			return w->currentIndex().isValid() && w->currentIndex().data().toString() == was;
		}
	return false;
}

static int checks, failures;

#define CHECK(cond, what)                                                                     \
	do {                                                                                  \
		checks++;                                                                     \
		if (!(cond)) {                                                                \
			failures++;                                                           \
			fprintf(stderr, "  FAIL search_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                             \
	} while (0)

#define NOTE "5050000000000000000000000000000000000000000000000000000000000001"
#define LINE "7070000000000000000000000000000000000000000000000000000000000002" \
             "0000000000000000000000000000000a"

static int silent, answered, stopped_short;
/* THE LATE HOST's HIT SCORED ABOVE THE FIRST, so it comes first (sec 2025). */
static int late_first;
static char last[400];
/* CONTACTS BEFORE AND AFTER BOB, each " NAME,KEY" or empty (sec 1989). */
static char first[128], after[128];

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (silent)
		return 0;
	/* BOB IS A CONTACT, so a search with him names one (sec 1318: the
	 * client finds the contact before asking). */
	if (!strcmp(line, "list contact 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok %d 0%s bob,b0b0000000000000000000000000000000000000000000000000000000000001%s\n",
		                        1 + (first[0] ? 1 : 0) + (after[0] ? 1 : 0), first, after);
	if (!strncmp(line, "fetch search", 12)) {
		snprintf(last, sizeof last, "%s", line);
		answered = 0;
		return (size_t)snprintf(reply, cap, "ok 2\n");
	}
	/* ONE HOST ANSWERED, then both, the line's host adding its hit. */
	if (!strcmp(line, "get search")) {
		/* A HOST THAT STOPPED SHORT, sec 1328: MORE 2. */
		if (stopped_short)
			return (size_t)snprintf(reply, cap, "ok 1 2 2 2 0 notes," NOTE ",160,1000,a%%20heron\n");
		if (answered++ == 0)
			return (size_t)snprintf(reply, cap, "ok 1 0 2 1 0 notes," NOTE ",160,1000,a%%20heron\n");
		if (late_first)
			return (size_t)snprintf(reply, cap,
			                        "ok 2 1 2 2 0 lines," LINE ",200,2000,heron%%2c%%20flying notes," NOTE
			                        ",160,1000,a%%20heron\n");
		return (size_t)snprintf(reply, cap,
		                        "ok 2 1 2 2 0 notes," NOTE ",160,1000,a%%20heron lines," LINE
		                        ",100,2000,heron%%2c%%20flying\n");
	}
	return (size_t)snprintf(reply, cap, "error not scripted\n");
}

int main(int argc, char **argv)
{
	/* OFFSCREEN, as every other view's test: run from `make test` on a
	 * desk it opened its window on the desktop, and under the sanitizers
	 * Qt's X11 platform left allocations LeakSanitizer reported. */
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_search_view view(node, nullptr);
	/* NO CAPITAL FROM A PHONE'S KEYBOARD, sec 1596: every field the view types
	 * a search into asks for none. */
	{
		int fields = 0, hinted = 0;

		for (QLineEdit *e : view.findChildren<QLineEdit *>()) {
			fields++;
			hinted += (e->inputMethodHints() & Qt::ImhNoAutoUppercase) != 0;
		}
		CHECK(fields >= 1 && hinted >= 1, "the search field lets a phone capitalise its first letter");
	}
	QString opened_store;
	QByteArray opened_key;

	view.on_open([&](const QString &store, const QByteArray &key) {
		opened_store = store;
		opened_key = key;
	});
	CHECK(!view.search(QStringLiteral("   ")), "an empty search was asked");
	CHECK(view.search(QStringLiteral("heron")) && !strcmp(last, "fetch search heron"),
	      "a search was not asked as fetch search");
	CHECK(view.rows().size() == 1 && view.rows()[0].startsWith(QStringLiteral("a heron | a note"))
	              && !view.settled() && view.status().contains(QStringLiteral("1 of 2")),
	      "the first host's hit was not shown, or the page was said whole");
	/* THE FIRST HIT CHOSEN while the second host has yet to answer: the
	 * poll that joins its hit refills the table, and the choice stays
	 * (sec 1488). */
	CHECK(kept_row(&view, "What the search found", 0, [&]() {
		      return view.poll() && view.settled() && view.rows().size() == 2
		             && view.rows()[1].startsWith(QStringLiteral("heron, flying | a conversation"));
	      }),
	      "the second host's hit did not join the page, or the hit chosen was dropped by it");
	/* THE HIT CHOSEN, NOT ITS ROW, sec 2025: the late host's better hit put
	 * above it, Open opened that one. */
	{
		late_first = 1;
		CHECK(view.search(QStringLiteral("heron")) && view.rows().size() == 1, "fixture: the first host's hit");
		view.select(0);
		opened_key.clear();
		CHECK(view.poll() && view.rows().size() == 2 && view.rows()[0].startsWith(QStringLiteral("heron, flying"))
		              && view.open() && opened_key == QByteArray::fromHex(NOTE),
		      "a late hit put above the one chosen took its row, and Open opened it");
		late_first = 0;
		CHECK(view.search(QStringLiteral("heron")) && view.poll() && view.rows().size() == 2, "fixture: as before");
	}
	CHECK(!view.status().contains(QStringLiteral("answered")), "a page every host answered was said partial");
	CHECK(!view.status().contains(QStringLiteral("newest")), "a page searched whole was said to be the newest only");
	CHECK(view.more() && !strcmp(last, "fetch search after lines," LINE ",100,2000 heron"),
	      "the next page was not asked after the last hit");
	CHECK(view.search(QStringLiteral("heron"), QStringLiteral("bob")) && !strcmp(last, "fetch search with bob heron"),
	      "a search with a contact did not name the contact");
	/* A FILTER IN THE WORDS, sec 1482: kept as where, left out as not,
	 * the rest searched; a filter alone lists (sec 1582). */
	CHECK(view.search(QStringLiteral("heron label:home -kind:list"))
	              && !strcmp(last, "fetch search where label=home not kind=list heron"),
	      "a filter in the words was not asked as the search's filter");
	CHECK(view.search(QStringLiteral("heron -kind:list")) && !strcmp(last, "fetch search not kind=list heron"),
	      "an exclusion beside words was not asked (sec 1591)");
	CHECK(view.search(QStringLiteral("kind:audio/ogg")) && !strcmp(last, "fetch search where kind=audio/ogg"),
	      "a filter alone was not asked as a listing");
	CHECK(view.search(QStringLiteral("bpm:120..130")) && !strcmp(last, "fetch search where bpm=120..130"),
	      "a span typed in the box was not asked as the filter's span (sec 1585)");
	CHECK(!view.search(QStringLiteral(" ")) && view.status() == QStringLiteral("Say what to search for."),
	      "a search of neither words nor a filter was asked, or not said");
	CHECK(view.search(QStringLiteral("10:30 heron")) && !strcmp(last, "fetch search 10:30 heron"),
	      "a word holding a colon was taken as a filter");
	CHECK(!view.search(QStringLiteral("heron"), QStringLiteral("nobody")) && view.status().contains(QStringLiteral("no such contact")),
	      "a search with no such contact was asked, or not said");
	stopped_short = 1;
	CHECK(view.search(QStringLiteral("heron")) && view.status().contains(QStringLiteral("only the newest")),
	      "a page from a host that stopped short was not said to be the newest only");
	stopped_short = 0;
	/* SELECT THEN OPEN, as the header has it, sec 1356: the row selected is
	 * the row opened. */
	CHECK(view.search(QStringLiteral("heron")) && view.poll() && view.rows().size() == 2,
	      "fixture: two hits listed");
	view.select(1);
	CHECK(view.open() && opened_store == QStringLiteral("lines"),
	      "select(1) then open() did not open the second hit");
	view.select(0);
	CHECK(view.open() && opened_store == QStringLiteral("notes"),
	      "select(0) then open() did not open the first hit");
	/* A FINDER'S KEYS, sec 1975: Down in the field goes into what was
	 * found, to the first hit; Return is still the search's own. */
	{
		QLineEdit *find = fzn_test_finder(&view, QStringLiteral("Search everything"));
		QTableWidget *t = view.findChild<QTableWidget *>();

		if (t)
			t->setCurrentIndex(QModelIndex());
		fzn_test_press(find, Qt::Key_Down);
		CHECK(find && t && t->currentRow() == 0 && view.focusWidget() == t,
		      "Down in the search field did not go to the first hit");
		last[0] = '\0';
		fzn_test_press(find, Qt::Key_Return);
		CHECK(!strcmp(last, "fetch search heron"), "Return in the search field no longer searched");
		view.hide();
	}
	/* A HOST'S OWN CHOOSER, sec 1357: the view's combos are the hooked kind,
	 * and opening one goes to the host's hook -- TalkBack opens a combo by
	 * calling showPopup, and a second window aborts a Widgets app under it. */
	{
		int hooked = 0, combos = 0;

		fzn_combo_box::set_popup([&hooked](QComboBox *) {
			hooked++;
			return true;
		});
		for (QComboBox *c : view.findChildren<QComboBox *>()) {
			combos++;
			CHECK(dynamic_cast<fzn_combo_box *>(c) != nullptr, "a combo of the view is not the hooked kind");
			c->showPopup();
		}
		fzn_combo_box::set_popup({});
		CHECK(combos > 0 && hooked == combos, "opening a combo did not go to the host's hook");
	}
	/* WHOM WITH, ITS LIST OPEN, sec 1989: a host's poll finding a contact
	 * more leaves the list open and pointing where it pointed, and fills
	 * it once closed. */
	{
		QComboBox *who = nullptr;

		for (QComboBox *c : view.findChildren<QComboBox *>())
			if (c->accessibleName().startsWith("Search what you share"))
				who = c;
		snprintf(after, sizeof after, " cy,%064d", 3);
		view.show();
		CHECK(view.refresh() && who && who->count() == 3, "fixture: mine, bob and cy");
		if (who) {
			who->showPopup();
			app.processEvents();
			who->view()->setCurrentIndex(who->model()->index(2, 0));
		}
		snprintf(first, sizeof first, " al,%064d", 4);
		const bool open = who && who->view()->isVisible();
		CHECK(open && view.refresh() && who->view()->isVisible()
		              && who->view()->currentIndex().data(Qt::UserRole).toString() == "cy",
		      "a refresh closed the open list of whom with, or moved what it pointed at");
		if (who)
			who->hidePopup();
		CHECK(view.refresh() && who && who->count() == 4 && who->itemData(1).toString() == "al",
		      "once closed, whom with was not read again");
		/* WHOM WITH GONE, sec 2199: Search does not turn to one's own. */
		QPushButton *go = nullptr;

		for (QPushButton *b : view.findChildren<QPushButton *>())
			if (b->text() == "Search")
				go = b;
		if (who && go) {
			who->setCurrentIndex(who->findData("cy"));
			after[0] = '\0';
			last[0] = '\0';
			CHECK(view.refresh() && who->currentIndex() < 0 && view.status().startsWith("\"With cy\" is no longer"), "whom with went, unsaid");
			go->click();
			CHECK(!last[0] && view.status() == "Choose where to look.", "whom with gone, one's own were searched");
			who->setCurrentIndex(0);
		}
		CHECK(who && go, "fixture: whom with, and Search");
		first[0] = after[0] = '\0';
		(void)view.refresh();
		view.hide();
	}
	silent = 1;
	CHECK(!view.search(QStringLiteral("heron")) && view.status() == QStringLiteral("The node did not answer."),
	      "a node that did not answer was not said");
	/* NO WIDER THAN A 320 px SCREEN, sec 1503: a phone's cover screen. */
	CHECK(view.minimumSizeHint().width() <= 320, "the view is wider than a 320 px cover screen");
	/* ON A PHONE'S WIDTH (sec 1705): what was found and where. */
	{
		QTableWidget *t = view.findChild<QTableWidget *>();

		view.set_narrow(true);
		CHECK(t && !t->isColumnHidden(0) && !t->isColumnHidden(1) && t->isColumnHidden(2)
		              && t->verticalHeader()->isHidden(),
		      "on a phone's width the search kept when, or row numbers");
		view.set_narrow(false);
		CHECK(t && !t->isColumnHidden(2), "back on a wide screen when stayed hidden");
	}
	/* WITH LARGE LETTERS the words keep room to be read, sec 2370. */
	{
		const QFont was = view.font();
		QFont large = was;
		const QLineEdit *const words = view.findChild<QLineEdit *>();

		large.setPointSizeF(was.pointSizeF() * 2);
		view.resize(320, 640);
		view.show();
		QApplication::processEvents();
		CHECK(words && words->width() < 200, "fixture: the words and where to look are one row");
		view.setFont(large);
		view.resize(320, 641);
		QApplication::processEvents();
		CHECK(words && words->width() > 290, "with large letters the words searched for were squeezed beside where to look");
		view.setFont(was);
		view.hide();
	}
	fzn_test_shot(&view, "search_view");
	if (failures) {
		fprintf(stderr, "search_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("search_view_test: all %d checks passed\n", checks);
	return 0;
}
