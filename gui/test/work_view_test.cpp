/*
 * work_view_test -- the estate's long work on a widget (sec 1705), against
 * a scripted node behind the ask callback: this device looking at its
 * library, a sibling fetching a film; each said with how far it has got;
 * the quiet summary a host shows; a sibling not reached said so, not left
 * out; nothing running anywhere said, the summary then empty; and the view
 * no wider than a 320 px screen.
 */

#include "../work_view.h"
#include "../metered_feed.h"
#include "../metered_notice.h"
#include "shot.h"

#include <QApplication>
#include <QElapsedTimer>
#include <QTreeWidget>
#include <QPushButton>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                   \
	do {                                                                                \
		checks++;                                                                   \
		if (!(cond)) {                                                              \
			failures++;                                                         \
			fprintf(stderr, "  FAIL work_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                           \
	} while (0)

#define LAPTOP "aaaa000000000000000000000000000000000000000000000000000000000000"

#define SONG "bbbb000000000000000000000000000000000000000000000000000000000001"

static int laptop_asked, idle, laptop_gone, next_added, adding, cancelled, fetching_here, removed;

/* WHAT THE CONNECTION COSTS, sec 2400, as the node says it: empty for a node from before. */
static char metered[256], metered_said[64];
static int files_wait, fetched;
static const char *wait_name = "holiday.mp4";

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (!strcmp(line, "get metered"))
		return (size_t)snprintf(reply, cap, "%s\n", metered[0] ? metered : "malformed what was asked");
	if (!strncmp(line, "set metered ", 12)) {
		snprintf(metered_said, sizeof metered_said, "%s", line + 12);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "fetch file " SONG)) {
		fetched++;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "rrpc jobs") && files_wait)
		return (size_t)snprintf(reply, cap, "ok waiting%%200%%203%%20files%%200%%20copies%%20of%%20the%%20library's%%20files%%0a"
		                                    "waiting%%200%%205%%20leaves%%200%%20root=" SONG "%%20%s%%0a"
		                                    "waiting-there%%200%%205%%20leaves%%200%%20root=" SONG "%%20boat.mp4%%0a\n",
		                        wait_name);
	if (!strcmp(line, "remove put now")) {
		cancelled++;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "list sibling 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 " LAPTOP ",-,1,0,laptop\n");
	if (!strcmp(line, "remove file " SONG)) {
		removed++;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "rrpc jobs") && fetching_here)
		return (size_t)snprintf(reply, cap, "ok fetching%%205%%2020%%20leaves%%200%%20root=" SONG "%%20song.ogg%%0a\n");
	if (!strcmp(line, "rrpc jobs") && next_added)
		return (size_t)snprintf(reply, cap, "ok adding%%201%%2020%%20leaves%%200%%20song.ogg%%0a\n");
	if (!strcmp(line, "rrpc jobs") && adding)
		return (size_t)snprintf(reply, cap, "ok adding%%2030%%20120%%20leaves%%200%%20film.mkv%%0a"
		                                    "adding%%200%%203%%20files%%200%%20files%%20waiting%%20to%%20be%%20added%%0a"
		                                    "checking%%2010%%2040%%20leaves%%200%%20photos.tar%%0a"
		                                    "importing%%20350%%200%%20entries%%200%%20Takeout.mbox%%0a"
		                                    "exporting%%20256%%201024%%20entries%%200%%20work.mbox%%0a"
		                                    "keeping%%20110%%20200%%20files%%200%%20copies%%20of%%20the%%20library%%0a"
		                                    "keeping%%2030%%20120%%20leaves%%200%%20film.mkv%%0a\n");
	if (!strcmp(line, "rrpc jobs"))
		return (size_t)snprintf(reply, cap, idle ? "ok none%%0a\n"
		                                         : "ok looking%%2012%%2030%%20files%%200%%20x%%0a\n");
	if (!strcmp(line, "rrpc jobs at " LAPTOP)) {
		laptop_asked++;
		if (laptop_gone)
			return (size_t)snprintf(reply, cap, "error the host did not answer\n");
		return (size_t)snprintf(reply, cap, idle ? "ok none%%0a\n"
		                                         : "ok fetching%%2050%%20200%%20leaves%%200%%20film.mkv%%0a\n");
	}
	return (size_t)snprintf(reply, cap, "ok\n");
}

/* EVERY DEVICE ASKED, sec 2202: a look, and the others' answers landed. */
static bool looked(fzn_work_view &v, bool answered)
{
	QElapsedTimer t;

	t.start();
	while (v.asking() && t.elapsed() < 30000)
		QCoreApplication::processEvents(QEventLoop::WaitForMoreEvents, 20);
	return answered && !v.asking();
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_work_view v(node, nullptr);

	/* THIS DEVICE AT ONCE, and nobody waited for, sec 2202. */
	CHECK(v.refresh() && v.asking() && !laptop_asked
	              && v.rows() == QStringList({ "This device", "  Looking at the library | 40% (12 of 30)",
	                                           "laptop", "  Asking..." })
	              && v.summary() == "Working: 1 thing",
	      "a look waited for another device, or did not say that it is being asked");
	CHECK(looked(v, true)
	              && v.rows() == QStringList({ "This device", "  Looking at the library | 40% (12 of 30)",
	                                           "laptop", "  Fetching film.mkv | 25%" }),
	      "each device's work was not listed under it, with how far it has got");
	if (failures)
		for (const QString &r : v.rows())
			fprintf(stderr, "    %s\n", r.toUtf8().constData());
	CHECK(v.summary() == "Working: 2 things on 2 devices" && v.status() == "Working: 2 things on 2 devices.",
	      "the quiet summary did not say how much runs where");
	/* AND WHAT IT SAID LAST STANDS while it is asked again. */
	CHECK(v.refresh() && v.asking() && v.rows().value(3) == "  Fetching film.mkv | 25%"
	              && v.summary() == "Working: 2 things on 2 devices" && looked(v, true) && laptop_asked == 2,
	      "a device asked again lost what it had said, or was not asked again");
	fzn_test_shot(&v, "work_view");
	/* A SIBLING NOT REACHED, said and not left out. */
	laptop_gone = 1;
	CHECK(looked(v, v.refresh()) && v.rows().value(2) == "laptop" && v.rows().value(3) == "  Not reached"
	              && v.summary() == "Working: 1 thing",
	      "a device not reached was left out, or counted as working");
	/* AND STILL CHOSEN AFTER A REFRESH, as every list keeps its row
	 * (fuzzypickles' a11y walk). */
	{
		QTreeWidget *tree = v.findChild<QTreeWidget *>();

		CHECK(v.choose_row(1, 0) && looked(v, v.refresh()) && tree && tree->currentItem()
		              && tree->currentItem()->text(0) == "Not reached" && tree->currentItem()->parent()
		              && tree->currentItem()->parent()->text(0) == "laptop",
		      "a refresh dropped the row chosen");
		/* AND A DEVICE FOLDED STAYS FOLDED (sec 2176). */
		if (tree)
			tree->topLevelItem(0)->setExpanded(false);
		CHECK(tree && looked(v, v.refresh()) && !tree->topLevelItem(0)->isExpanded() && tree->topLevelItem(1)->isExpanded(),
		      "a refresh opened the device somebody had folded, or folded another");
		if (tree)
			tree->topLevelItem(0)->setExpanded(true);
	}
	laptop_gone = 0;
	/* ADDING AND CHECKING IN A PERSON'S WORDS (sec 1721), not a bare
	 * file's name: the file taken in, how many wait, the file checked. */
	adding = 1;
	CHECK(looked(v, v.refresh()) && v.rows().value(1) == "  Adding film.mkv | 25%"
	              && v.rows().value(2) == "  Files waiting to be added | 3 waiting"
	              && v.rows().value(3) == "  Checking photos.tar is whole | 25%"
	              && v.rows().value(4) == "  Importing Takeout.mbox | 350 read"
	              && v.rows().value(5) == "  Exporting work.mbox | 256 of 1024"
	              && v.rows().value(6) == "  Keeping copies of the library's files | 55% (110 of 200)"
	              && v.rows().value(7) == "  Keeping a copy of film.mkv | 25%",
	      "adding, checking, importing or exporting was not said in a person's words");
	if (failures)
		for (const QString &r : v.rows())
			fprintf(stderr, "    %s\n", r.toUtf8().constData());
	fzn_test_shot(&v, "work_view_adding");
	/* THE ADD RUNNING HERE CANCELLED (sec 1802); not the line counting the
	 * waiting, and not another device's work. */
	CHECK(v.choose_row(0, 1) && !v.can_cancel() && !v.cancel() && cancelled == 0,
	      "the line counting files waiting offered to cancel");
	CHECK(v.choose_row(1, 0) && !v.can_cancel(), "another device's work offered to cancel from here");
	/* ANOTHER ADDED BY THE TIME IT IS PRESSED, sec 2199: that one goes on. */
	next_added = 1;
	CHECK(v.choose_row(0, 0) && v.can_cancel() && !v.cancel() && cancelled == 0
	              && v.status() == "Nothing was cancelled: this was over by then. Adding film.mkv"
	              && v.rows().value(1).startsWith("  Adding song.ogg"),
	      "the file being added by the time of the press was cancelled for the one chosen");
	next_added = 0;
	CHECK(looked(v, v.refresh()), "fixture: film.mkv being added");
	CHECK(v.choose_row(0, 0) && v.can_cancel() && v.cancel() && cancelled == 1
	              && v.status() == "Cancelled: Adding film.mkv." && looked(v, true)
	              && v.status() == "Cancelled: Adding film.mkv.",
	      "the add running here was not cancelled, or not said");
	adding = 0;
	/* A FETCH HERE STOPPED (sec 1810): its root read off the node's line,
	 * not shown; the button says what it does; the file removed by root. */
	fetching_here = 1;
	CHECK(looked(v, v.refresh()) && v.rows().value(1) == "  Fetching song.ogg | 25%",
	      "a fetch here was not said by its name alone");
	bool stop_said = false;
	CHECK(v.choose_row(0, 0) && v.can_cancel(), "a fetch here was not offered to stop");
	for (QPushButton *b : v.findChildren<QPushButton *>())
		stop_said = stop_said || (b->text() == "Stop fetching" && b->isEnabled());
	CHECK(stop_said,
	      "a fetch here was not offered to stop, in those words");
	CHECK(v.cancel() && removed == 1 && v.status() == "Stopped: Fetching song.ogg; what had arrived is gone.",
	      "stopping a fetch did not remove the file by its root, or was not said");
	fetching_here = 0;
	/* WHAT WAITS FOR WI-FI, sec 2400: no work under way, each with a person's Now, and the line
	 * over them for all. */
	files_wait = 1;
	laptop_gone = 1;
	snprintf(metered, sizeof metered, "ok metered by=program system=unknown program=yes chosen=unknown wait limit=2097152 "
	                                  "waiting=4,9437184 there=1,5242880 asked=0");
	auto *line = static_cast<fzn_metered_line *>(v.findChild<QFrame *>("metered_line"));
	CHECK(looked(v, v.refresh())
	              && v.rows().mid(0, 4) == QStringList({ "This device", "  Copies of the library's files wait for Wi-Fi | 3 waiting",
	                                                     "  holiday.mp4 waits for Wi-Fi | 0%",
	                                                     "  boat.mp4 waits for the Wi-Fi of the device that has it | 0%" })
	              && v.summary().isEmpty() && v.status() == "Nothing is running; some files wait.",
	      "what waits for Wi-Fi was not said for what it is, or counted as work");
	if (failures)
		for (const QString &r : v.rows())
			fprintf(stderr, "    %s\n", r.toUtf8().constData());
	/* A NAME THAT RUNS THE OTHER WAY is set apart from the words around it, sec 2370. */
	wait_name = "\xd7\xa1\xd7\xa8\xd7\x98";
	CHECK(looked(v, v.refresh())
	              && v.rows().value(2) == "  " + (QChar(0x2068) + QString::fromUtf8(wait_name) + QChar(0x2069)) + " waits for Wi-Fi | 0%",
	      "a file's name in Hebrew was not set apart in what waits");
	wait_name = "holiday.mp4";
	CHECK(looked(v, v.refresh()), "what waits was not read again");
	CHECK(line && line->text() == "4 file(s) wait for Wi-Fi, 9.0 MB in all." && line->action() == "Get them now",
	      "how much waits for Wi-Fi was not said over the list, with its Now");
	/* HEARD AS ITS OWN, beside a view's other notice. */
	bool own = false;
	for (QPushButton *b : line ? line->findChildren<QPushButton *>() : QList<QPushButton *>())
		own = own || b->accessibleName() == "Dismiss what is said of files that wait";
	CHECK(own, "the Dismiss of what waits is heard as any other notice's");
	fzn_test_shot(&v, "work_view_waits");
	fzn_test_shots([]() {
		auto *w = new fzn_work_view(node, nullptr);
		(void)looked(*w, w->refresh());
		(void)w->choose_row(0, 1);
		return w;
	}, "work_waits");
	CHECK(v.choose_row(0, 0) && !v.can_cancel(), "the library's copies offered to be got one by one");
	bool now_said = false;
	CHECK(v.choose_row(0, 1) && v.can_cancel(), "a file that waits was not offered now");
	for (QPushButton *b : v.findChildren<QPushButton *>())
		now_said = now_said || (b->text() == "Get it now" && b->isEnabled());
	CHECK(now_said && v.cancel() && fetched == 1 && v.status() == "It comes now, without waiting for Wi-Fi.",
	      "a file that waits was not fetched at a person's Now");
	CHECK(v.choose_row(0, 2) && v.cancel() && fetched == 2, "one that waits for another device was not fetched at a person's Now");
	CHECK(line && line->act() && !strcmp(metered_said, "now"), "Get them now did not tell the node");
	snprintf(metered, sizeof metered, "ok metered by=system system=yes program=unknown chosen=unknown now limit=2097152 "
	                                  "waiting=0,0 there=0,0 asked=0");
	CHECK(looked(v, v.refresh()) && line && line->action() == "Wait for Wi-Fi" && line->act() && !strcmp(metered_said, "wait"),
	      "a person who chose not to wait was not told so, or could not wait after all");
	laptop_gone = files_wait = 0;
	{
		/* THE WORDS for each state, and since when others wait, past three days. */
		fzn_rpc_metered_t m;
		QString act;
		int now = 0;

		memset(&m, 0, sizeof m);
		CHECK(fzn_metered_words(m, &act, &now).isEmpty() && act.isEmpty(), "a connection nothing waits for was said");
		m.there = 2;
		CHECK(fzn_metered_words(m, &act, &now) == "2 file(s) wait until another device of yours is on Wi-Fi." && act.isEmpty(),
		      "what waits for another device was not said, or had a button that does nothing");
		m.there = 0;
		m.metered = 1;
		m.asked_s = FZN_METERED_LONG_S - 1u;
		CHECK(fzn_metered_words(m, &act, &now).isEmpty(), "others waiting for two days was said as news");
		m.asked_s = FZN_METERED_LONG_S;
		CHECK(fzn_metered_words(m, &act, &now).startsWith("Large files on this device have not been copied to your other devices "
		                                                  "since ") && act == "Copy them now" && now == 1,
		      "files only here for days were not said, or not with a Now");
	}
	{
		/* A PHONE'S WORD, told when it is another and when it could not be told. */
		fzn_rpc_metered_word_t word = FZN_RPC_METERED_PAID;
		fzn_metered_feed feed(&v, node, nullptr, [&word]() { return word; });

		metered_said[0] = '\0';
		feed.look();
		CHECK(feed.running() && !strcmp(metered_said, "system yes"), "a phone on mobile data was not said to be");
		metered_said[0] = '\0';
		feed.look();
		CHECK(!metered_said[0], "the same word was told again");
		word = FZN_RPC_METERED_FREE;
		feed.look();
		CHECK(!strcmp(metered_said, "system no"), "a phone on Wi-Fi again was not said to be");
		fzn_metered_feed none(&v, node, nullptr);
		CHECK(!none.running(), "a system that fuzznetd asks for itself was asked here");
	}
	metered[0] = '\0';
	/* NOTHING RUNNING ANYWHERE: said, and nothing for a host to show. */
	idle = 1;
	CHECK(looked(v, v.refresh()) && v.summary().isEmpty() && v.status() == "Nothing is running anywhere."
	              && v.rows() == QStringList({ "This device", "  Nothing running", "laptop", "  Nothing running" }),
	      "nothing running was not said, or left a summary to show");
	CHECK(v.minimumSizeHint().width() <= 320, "the view was wider than a 320 px screen");
	if (failures) {
		fprintf(stderr, "gui work_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui work_view_test: all %d checks passed\n", checks);
	return 0;
}
