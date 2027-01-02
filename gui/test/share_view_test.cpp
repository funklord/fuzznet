/*
 * share_view_test -- what another program shares, sent to a conversation,
 * fuzznet sec 1257, against a scripted node: this user's contacts and
 * groups listed and narrowed by the filter; a path that is no file
 * refused; a file stored here and sent to the contact chosen, the host
 * told where; a text sent to a group; a refusal said, the words kept.
 */
#include "../share_view.h"
#include "../staged_bar.h"
#include "find_keys.h"
#include "shot.h"
#include "../staged_file.h"

#include <QApplication>
#include <QBuffer>
#include <QElapsedTimer>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QImage>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QTimer>
#include <QMouseEvent>
#include <QScrollBar>
#include <QTemporaryDir>
#include <QTemporaryFile>
#include <QToolButton>

#include <functional>

#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int checks, failures;

#define CHECK(cond, what)                                                                       \
	do {                                                                                    \
		checks++;                                                                       \
		if (!(cond)) {                                                                  \
			failures++;                                                             \
			fprintf(stderr, "  FAIL share_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                               \
	} while (0)

#define BOB "b0b0000000000000000000000000000000000000000000000000000000000001"
#define DAN "da40000000000000000000000000000000000000000000000000000000000003"
#define FAMILY "f0f0000000000000000000000000000000000000000000000000000000000009"
#define ZED "2ed0000000000000000000000000000000000000000000000000000000000007"
#define ROOT "5555555555555555555555555555555555555555555555555555555555555555"
#define KEY "6666666666666666666666666666666666666666666666666666666666666666"

static char last_put[512], last_add[1024];
static int refuse_send;
/* EVERY LINE SENT, in order, and who is not reached (sec 2320). */
static QStringList adds;
static QByteArray refuse_to;
/* STOPPED once two lines went, before the next file is begun. */
static fzn_share_view *stop_at_two;
static int refuse_at; /* the line, counted from 1 in `adds`, that is refused */

/* THE NODE'S QUEUE (sec 1709): on, an add held running, and whether its
 * put was cancelled. */
static int queued, polls, held_running, cancelled_put;

/* MANY CONTACTS, for a list that scrolls (sec 1989): the listing as the
 * node says it, or empty for the three above. */
static char many[8192];

/* `n` contacts p00..p(n-1), and `first` before them when not NULL, but
 * not `left_out`. */
static void many_contacts(int n, const char *first, int left_out)
{
	int at = snprintf(many, sizeof many, "ok %d 0", n + (first ? 1 : 0) - (left_out >= 0 ? 1 : 0));

	if (first)
		at += snprintf(many + at, sizeof many - (size_t)at, " %s,%064d", first, 99);
	for (int i = 0; i < n; i++)
		if (i != left_out)
			at += snprintf(many + at, sizeof many - (size_t)at, " p%02d,%064d", i, i + 1);
}

/* LONG WORK'S END, waited for (sec 1710): the event loop spun until the
 * view is idle, 30 s at most; what began it passed through. */
static bool settled(fzn_share_view &v, bool begun)
{
	QElapsedTimer t;

	t.start();
	while (v.working() && t.elapsed() < 30000)
		QCoreApplication::processEvents(QEventLoop::WaitForMoreEvents, 50);
	return begun;
}

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	/* A NODE BEFORE THE QUEUE (sec 1709): the file put in one request,
	 * which these checks read. */
	/* WITH THE QUEUE, when asked (sec 1709): an id, running once, then
	 * done -- or running until stopped, its cancel kept. */
	if (!strncmp(line, "add put ", 8)) {
		if (!queued)
			return (size_t)snprintf(reply, cap, "error unknown verb\n");
		polls = 0;
		return (size_t)snprintf(reply, cap, "ok 41\n");
	}
	if (queued && !strcmp(line, "get put 41")) {
		if (polls++ < 1 || held_running)
			return (size_t)snprintf(reply, cap, "ok running 3 10 x\n");
		return (size_t)snprintf(reply, cap, "ok done %064d%064d%016x private\n", 7, 8, 3u);
	}
	if (queued && !strcmp(line, "remove put 41")) {
		cancelled_put = 1;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	(void)ctx;
	if (!strcmp(line, "list contact 0") && many[0])
		return (size_t)snprintf(reply, cap, "%s\n", many);
	if (!strcmp(line, "list contact 0"))
		return (size_t)snprintf(reply, cap, "ok 3 0 bob," BOB " dan," DAN " zed," ZED ",retired\n");
	if (!strcmp(line, "list group 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 family,3," FAMILY ",1\n");
	if (!strncmp(line, "put file ", 9)) {
		snprintf(last_put, sizeof last_put, "%s", line);
		return (size_t)snprintf(reply, cap, "ok " ROOT KEY "0000000000000005 private\n");
	}
	if (!strncmp(line, "add ", 4)) {
		snprintf(last_add, sizeof last_add, "%s", line);
		adds << QString::fromUtf8(line);
		if (stop_at_two && adds.size() == 2)
			QTimer::singleShot(0, stop_at_two, []() { stop_at_two->stop(); });
		if (refuse_send || adds.size() == refuse_at || (!refuse_to.isEmpty() && strstr(line, refuse_to.constData())))
			return (size_t)snprintf(reply, cap, "denied bob is not reachable\n");
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	return (size_t)snprintf(reply, cap, "error no such thing\n");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_share_view v(node, nullptr);
	QString told;
	QTemporaryFile f(QStringLiteral("%1/fzn-share-test-XXXXXX.txt").arg(QDir::tempPath()));

	v.on_sent([&told](const QString &to) { told = to; });
	CHECK(v.refresh() && v.listed() == QStringList({ "bob", "dan", "family (group)" }),
	      "this user's contacts and groups were not listed, a group by its name, said to be one");
	v.set_filter("FAM");
	CHECK(v.listed() == QStringList({ "family (group)" }), "the filter did not narrow the list, whatever its case");
	/* NARROWED TO NOTHING, THE LIST SAYS WHY (sec 2176), and is itself again
	 * once a row is in it. */
	{
		const auto said = [&v]() {
			const QLabel *words = v.findChild<QLabel *>(QStringLiteral("qtkit_empty_words"));
			return words && !words->isHidden() ? words->text() : QString();
		};
		CHECK(said().isEmpty(), "words stood over a list with a row in it");
		v.set_filter("zebra");
		CHECK(v.listed().isEmpty() && said() == "No contact or group has that in its name.",
		      "a list narrowed to nothing was a blank rectangle");
		fzn_test_shot(&v, "share_view_none");
		v.set_filter("");
		app.processEvents();
		CHECK(said().isEmpty(), "the words stayed over the list filled again");
	}
	CHECK(v.listed().size() == 3, "an empty filter did not list them all again");
	CHECK(!v.listed().contains("zed"), "a retired contact was offered to share with");

	/* NOT A FILE: refused, and nothing to send. */
	CHECK(!v.set_file("/nonexistent/fzn-share") && v.status().contains("not a file") && !settled(v, v.send()),
	      "a path that is no file was taken");

	/* A SEQUENTIAL SOURCE whose size nobody says -- a pipe, as a cloud
	 * provider's picked file may be: copied whole, where atEnd() before the
	 * first byte once made the copy empty and said whole. */
	{
		int ends[2];
		QFile in;
		QBuffer out;
		const QByteArray said = QByteArray("a pipe's words, ").repeated(5000);

		CHECK(pipe(ends) == 0 && write(ends[1], said.constData(), 16 * 1024) == 16 * 1024,
		      "fixture: a pipe holding words");
		/* the rest written from a child, so the reader meets a pause */
		const pid_t child = fork();
		if (child == 0) {
			close(ends[0]);
			signal(SIGPIPE, SIG_DFL);
			usleep(100000);
			(void)!write(ends[1], said.constData() + 16 * 1024, (size_t)said.size() - 16 * 1024);
			_exit(0);
		}
		close(ends[1]);
		CHECK(in.open(ends[0], QIODevice::ReadOnly, QFileDevice::AutoCloseHandle) && in.isSequential()
		              && out.open(QIODevice::WriteOnly) && fzn_copy_whole(in, out) && out.data() == said,
		      "a pipe was not copied whole by fzn_copy_whole");
		/* closed before the wait, so a writer a short copy left blocked
		 * is ended by the pipe it writes to, not waited for */
		in.close();
		waitpid(child, nullptr, 0);
	}

	/* A FILE, to bob: stored here, private, and sent as a line. */
	CHECK(f.open() && f.write("hello") == 5, "fixture: a file to share");
	f.close();
	CHECK(v.set_file(f.fileName()) && v.shared().contains(QFileInfo(f.fileName()).fileName())
	              && v.shared().contains("5 bytes"),
	      "the file shared was not said by its name and size");
	CHECK(!settled(v, v.send()), "something was sent with no conversation chosen");
	v.choose(0);
	CHECK(v.chosen() == "bob" && settled(v, v.send()) && !strncmp(last_put, "put file ", 9)
	              && strstr(last_put, QFile::encodeName(f.fileName()).constData())
	              && !strncmp(last_add, "add message bob out ", 20) && strstr(last_add, "attach " ROOT)
	              && told == "bob" && v.status().startsWith("Sent "),
	      "the file was not stored here and sent to bob as a line, the host told where");

	/* A PHONE'S PICKED FILE (sec 1566), walked with a plain one: taken,
	 * said by name and size, and sent through a staged copy. */
	fzn_stage_force(true);
	last_put[0] = '\0';
	CHECK(v.set_file(f.fileName()) && v.shared().contains("5 bytes") && settled(v, v.send())
	              && !strncmp(last_put, "put file ", 9)
	              && !strstr(last_put, QFile::encodeName(f.fileName()).constData()) && strstr(last_put, "/share-"),
	      "a picked file was refused, or sent by its own path rather than a staged copy");
	fzn_stage_force(false);
	/* WORDS, to the group. */
	told.clear();
	last_add[0] = '\0';
	CHECK(v.set_text("see you at eight") && v.shared() == "see you at eight", "the words shared were not shown");
	v.choose(2);
	CHECK(v.chosen() == "@family" && settled(v, v.send()) && strstr(last_add, "family") && strstr(last_add, "see")
	              && told == "@family",
	      "the words were not sent to the group chosen, the host told where");

	/* SENT ONCE (sec 1573): nothing held after, so a second press or an
	 * activation sends nothing again. */
	last_add[0] = '\0';
	CHECK(!settled(v, v.send()) && !last_add[0] && v.shared().isEmpty() && v.status().startsWith("Sent to family (group)"),
	      "what went was sent again, or the notice of it was lost");

	/* A FINDER'S KEYS, sec 1975: Down in the field goes into the list, to
	 * the first found; Return sends to it, as activating the row does, and
	 * says no returnPressed. */
	{
		QLineEdit *find = fzn_test_finder(&v, QStringLiteral("Find a person or a group"));
		QListWidget *list = v.findChild<QListWidget *>();
		int returned = 0;

		if (find)
			QObject::connect(find, &QLineEdit::returnPressed, [&returned]() { returned++; });
		v.set_filter("FAM");
		if (list)
			list->setCurrentRow(-1);
		fzn_test_press(find, Qt::Key_Down);
		CHECK(find && list && v.chosen() == "@family" && v.focusWidget() == list,
		      "Down in the finder did not go to the first found");
		told.clear();
		last_add[0] = '\0';
		CHECK(v.set_text("from the finder"), "fixture: words to share");
		if (list)
			list->setCurrentRow(-1);
		fzn_test_press(find, Qt::Key_Return);
		(void)settled(v, true);
		CHECK(told == "@family" && strstr(last_add, "finder") && !returned,
		      "Return in the finder did not send to the first found");
		v.set_filter("");
		v.hide();
	}

	/* REFUSED: said, and the words kept. */
	refuse_send = 1;
	told.clear();
	v.set_text("see you at eight");
	v.choose(0);
	/* BEGUN, the refusal said when it comes (sec 1710). */
	CHECK(settled(v, v.send()) && v.status() == "bob is not reachable" && v.shared() == "see you at eight" && told.isEmpty(),
	      "a refusal was not said, or the words were lost, or the host told it went");

	refuse_send = 0;
	/* SEVERAL FILES AT ONCE, and words with them (sec 1573): each stored
	 * and attached, the words after, all said, nothing held after. */
	{
		QTemporaryFile a, b;
		a.open();
		a.write("one");
		a.close();
		b.open();
		b.write("two!");
		b.close();
		v.set_text(QString());
		CHECK(v.set_files({ a.fileName(), b.fileName() }) && v.set_text("look at these")
		              && v.shared().startsWith("Send 2 files, 7 bytes, and these words"),
		      "two files and words together were not said as such");
		int puts = 0;
		last_put[0] = last_add[0] = '\0';
		adds.clear();
		v.choose(0);
		const bool sent = settled(v, v.send());
		puts = strstr(last_put, QFile::encodeName(b.fileName()).constData()) ? 1 : 0;
		/* THE WORDS WITH THE FIRST, sec 2320, in one line with it. */
		CHECK(sent && puts && adds.size() == 2 && adds[0].contains(" words look%20at%20these") && !adds[1].contains("look")
		              && v.shared().isEmpty()
		              && v.status().contains(QFileInfo(a.fileName()).fileName())
		              && v.status().contains(QFileInfo(b.fileName()).fileName()),
		      "two files and their words were not each sent and said");
	}
	/* THROUGH THE NODE'S QUEUE, A STEP AT A TIME (secs 1709, 1710): taken
	 * by its id and sent; and one held running, stopped, its put
	 * cancelled in the node and the stop said. */
	{
		QTemporaryFile a;
		a.open();
		a.write("three");
		a.close();
		queued = 1;
		last_add[0] = '\0';
		v.choose(0);
		CHECK(v.set_file(a.fileName()) && settled(v, v.send()) && strstr(last_add, "attach ")
		              && v.status().startsWith("Sent "),
		      "a file taken through the node's queue was not sent");
		held_running = 1;
		cancelled_put = 0;
		v.choose(0);
		polls = 0;
		const bool begun = v.set_file(a.fileName()) && v.send();
		/* UNTIL THE NODE HOLDS THE PUT, not a count of events: since sec
		 * 1773 a file is made ready off this thread first, and a stop
		 * before the put began cancelled nothing in the node -- a loaded
		 * machine failed here, four turns of the loop being too few. */
		QElapsedTimer held;
		held.start();
		while (v.working() && polls < 1 && held.elapsed() < 30000)
			QCoreApplication::processEvents(QEventLoop::WaitForMoreEvents, 50);
		const bool live = v.working();
		v.stop();
		CHECK(begun && live && !v.working() && cancelled_put && v.status() == "Stopped sending; nothing went.",
		      "a send through the queue was not live, or stopping it did not cancel its put and say so");
		held_running = 0;
		/* CHANGED WHILE A FILE IS TAKEN IN, sec 2202: what stood at the press
		 * goes; what was written or shared since stays, and is said. */
		QLineEdit *words = nullptr;
		for (QLineEdit *e : v.findChildren<QLineEdit *>())
			if (e->text() == "as it was")
				words = e;
		CHECK(!words && v.set_files({ a.fileName() }) && v.set_text("as it was"), "fixture: a file and words");
		for (QLineEdit *e : v.findChildren<QLineEdit *>())
			if (e->text() == "as it was")
				words = e;
		told.clear();
		last_add[0] = '\0';
		v.choose(0);
		const bool going = v.send();
		if (words)
			words->setText("as it is now");
		CHECK(words && settled(v, going) && strstr(last_add, "as%20it%20was") && words->text() == "as it is now"
		              && told.isEmpty() && v.status().startsWith("Sent ")
		              && v.status().endsWith("What you changed since is not sent yet."),
		      "words changed while they were sent went in their place, or were let go unsent");
		CHECK(settled(v, v.send()) && strstr(last_add, "as%20it%20is%20now") && told == "bob" && v.shared().isEmpty(),
		      "what was changed since could not be sent after");
		QTemporaryFile b;
		b.open();
		b.write("four");
		b.close();
		CHECK(v.set_file(a.fileName()), "fixture: a file");
		told.clear();
		v.choose(0);
		const bool first = v.send() && v.set_file(b.fileName());
		CHECK(settled(v, first) && v.shared().contains(QFileInfo(b.fileName()).fileName())
		              && !v.shared().contains(QFileInfo(a.fileName()).fileName()) && told.isEmpty(),
		      "a file shared while another was sent was let go unsent");
		v.choose(0);
		CHECK(settled(v, v.send()) && v.shared().isEmpty(), "fixture: nothing held");
		queued = 0;
	}
	/* DON'T SEND (sec 1573): nothing held, the host told. */
	{
		bool declined = false;
		v.on_declined([&declined]() { declined = true; });
		v.set_text("never mind");
		v.decline();
		CHECK(declined && v.shared().isEmpty() && !settled(v, v.send()) && v.status() == "Not sent.",
		      "a share declined was kept, or the host not told");
	}

	/* THE NAME UNDER THE FINGER STAYS ITS OWN, sec 1989: a host's poll
	 * that finds nothing new leaves the list as it was, scrolled where the
	 * person scrolled it; one that finds a change keeps the choice and the
	 * scroll; and one while a finger is down on the list waits for it to
	 * be let go -- fuzzypickles' "Send to", filled anew under a finger,
	 * let go on another's name. */
	{
		QListWidget *list = v.findChild<QListWidget *>();

		many_contacts(40, nullptr, -1);
		v.set_filter("");
		v.resize(300, 300);
		v.show();
		app.processEvents();
		CHECK(v.refresh() && v.listed().size() == 41, "fixture: forty contacts and a group");
		v.choose(30);
		app.processEvents();
		list->scrollToItem(list->item(30));
		app.processEvents();
		const int scrolled = list->verticalScrollBar()->value();
		const QPoint at = list->visualItemRect(list->item(30)).center();
		QListWidgetItem *was = list->item(30);
		CHECK(scrolled > 0 && list->itemAt(at) && list->itemAt(at)->text() == "p30", "fixture: p30 scrolled to");
		CHECK(v.refresh() && list->item(30) == was && list->verticalScrollBar()->value() == scrolled
		              && list->itemAt(at) && list->itemAt(at)->text() == "p30" && v.chosen() == "p30",
		      "a refresh that found nothing new filled the list again, moving it under the person");
		many_contacts(40, "aaron", -1);
		app.processEvents();
		CHECK(v.refresh() && v.listed().size() == 42 && v.chosen() == "p30" && list->currentRow() == 31
		              && list->verticalScrollBar()->value() == scrolled,
		      "a refresh that found a new contact lost the one chosen, or the scroll");
		/* A FINGER DOWN on p30, and p05 gone meanwhile: nothing moves
		 * until it is let go. */
		const QPoint on = list->visualItemRect(list->item(31)).center();
		{
			QMouseEvent press(QEvent::MouseButtonPress, on, list->viewport()->mapToGlobal(on), Qt::LeftButton,
			                  Qt::LeftButton, Qt::NoModifier);
			QCoreApplication::sendEvent(list->viewport(), &press);
		}
		many_contacts(40, "aaron", 5);
		(void)v.refresh();
		CHECK(list->itemAt(on) && list->itemAt(on)->text() == "p30" && v.listed().contains("p05"),
		      "a refresh under a finger held on the list moved another name under it");
		{
			QMouseEvent release(QEvent::MouseButtonRelease, on, list->viewport()->mapToGlobal(on), Qt::LeftButton,
			                    Qt::NoButton, Qt::NoModifier);
			QCoreApplication::sendEvent(list->viewport(), &release);
		}
		/* AS SOON AS IT IS LET GO, by qtkit_refill, which looks every 50 ms
		 * (sec 2045). */
		QElapsedTimer waited;
		waited.start();
		do
			QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
		while (v.listed().contains("p05") && waited.elapsed() < 2000);
		CHECK(!v.listed().contains("p05") && v.chosen() == "p30",
		      "once the finger was let go, the list held for it was not filled, or lost the choice");
		many[0] = '\0';
		(void)v.refresh();
		v.choose(0);
		v.hide();
	}

	/* NO WIDER THAN A 320 px SCREEN, sec 1503: a phone's cover screen. */
	CHECK(v.minimumSizeHint().width() <= 320, "the view is wider than a 320 px cover screen");
	/* A PHOTOGRAPH SHARED IN goes as a copy without where it was taken, sec 1773. */
	CHECK(v.set_file("media/test/fixture/photo.jpg") && settled(v, v.send()) && !strncmp(last_put, "put file ", 9)
	              && !strstr(last_put, "photo.jpg") && strstr(last_add, "photo.jpg"),
	      "a photograph shared in was sent itself, its place in it");

	/* PREPARED IN ITS CONVERSATION, sec 2320: one ticked is given to the host and nothing goes
	 * from here; several are sent to at once, the words with the first file of each. */
	{
		fzn_share_view w(node, nullptr);
		QTemporaryDir dir;
		const QString beach = dir.filePath("beach.jpg"), plan = dir.filePath("plan.txt"), lake = dir.filePath("lake.png");
		QStringList given;
		QString words, went;
		bool opens = true;
		{
			QImage img(300, 200, QImage::Format_RGB32);
			QFile text(plan);
			img.fill(QColor(90, 140, 200));
			CHECK(img.save(beach) && img.save(lake) && text.open(QIODevice::WriteOnly) && text.write("at ten") == 6, "fixture: three files");
		}
		const auto shots = [&w](const char *name) {
			const QString to = qEnvironmentVariable("FZN_SHOT_DIR");

			for (const QSize &size : { QSize(320, 560), QSize(360, 640), QSize(640, 360), QSize(800, 600) }) {
				if (to.isEmpty())
					return;
				w.resize(size);
				QCoreApplication::processEvents();
				(void)w.grab().save(QStringLiteral("%1/%2-%3.png").arg(to, QLatin1String(name)).arg(size.width()));
			}
		};
		const auto seen = [](const std::function<bool()> &so) {
			QElapsedTimer t;
			for (t.start(); !so() && t.elapsed() < 30000;)
				QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
			return so();
		};

		w.on_sent([&went](const QString &to) { went = to; });
		w.on_prepare([&](const QString &to, const QStringList &files, const QString &said) {
			given = QStringList(to) + files;
			words = said;
			return opens;
		});
		w.resize(360, 640);
		w.show();
		QListWidget *const list = w.findChild<QListWidget *>();
		CHECK(w.refresh() && w.set_files({ beach, plan }) && w.set_text("from the walk") && w.send_words() == "Next" && !w.send(),
		      "a share with nobody chosen could be sent");
		w.choose(0);
		adds.clear();
		CHECK(w.send_words() == "Next" && w.chosen() == "bob", "one chosen is sent to without being looked at");
		opens = false;
		CHECK(!w.send() && w.status() == "The conversation with bob could not be opened. Nothing was sent." && w.shared().contains("2 files"),
		      "a conversation that did not open took what was shared with it");
		opens = true;
		CHECK(w.send() && given == QStringList({ "bob", beach, plan }) && words == "from the walk" && adds.isEmpty() && w.all_chosen().isEmpty()
		              && went.isEmpty() && w.status().isEmpty() && w.shared().isEmpty() && !w.send(),
		      "what was shared was not given to its conversation, or was sent as well");

		/* SEVERAL, ticked by a press, by Space, and from the finder. */
		CHECK(w.set_files({ beach, plan, lake }), "fixture: shared again");
		QCoreApplication::processEvents();
		/* NOT BY EVENTS MADE HERE, which hold no button down and are taken for a screen reader's. */
		const auto press = [list](int row) { Q_EMIT list->itemClicked(list->item(row)); };
		const auto by_reader = [list](int row) {
			list->selectionModel()->setCurrentIndex(list->model()->index(row, 0), QItemSelectionModel::NoUpdate);
			list->selectionModel()->select(list->model()->index(row, 0), QItemSelectionModel::ClearAndSelect);
			QCoreApplication::processEvents();
		};
		by_reader(2);
		CHECK(w.all_chosen() == QStringList({ "@family" }), "a screen reader's double tap chose nobody");
		by_reader(2);
		CHECK(w.all_chosen().isEmpty(), "a screen reader cannot take one back");
		/* READ AGAIN with a row selected, as the arrows leave it. */
		many_contacts(3, nullptr, -1);
		(void)w.refresh();
		list->setCurrentRow(1);
		QCoreApplication::processEvents();
		many_contacts(3, "aaron", -1);
		(void)w.refresh();
		CHECK(w.listed().value(2) == "p01" && list->currentRow() == 2, "contacts read again lost the keyboard's place");
		QCoreApplication::processEvents();
		many[0] = '\0';
		(void)w.refresh();
		QCoreApplication::processEvents();
		CHECK(w.all_chosen().isEmpty(), "contacts read again chose somebody nobody chose");
		press(0);
		list->setCurrentRow(1);
		CHECK(w.all_chosen() == QStringList({ "bob" }), "going past a row chose it");
		fzn_test_press(list, Qt::Key_Space);
		w.set_filter("fam");
		fzn_test_press(fzn_test_finder(&w, QStringLiteral("Find a person or a group")), Qt::Key_Return);
		w.set_filter("");
		CHECK(w.all_chosen() == QStringList({ "bob", "dan", "@family" }) && w.send_words() == "Send to 3" && list->item(2)->checkState() == Qt::Checked
		              && list->item(2)->data(Qt::AccessibleTextRole).toString() == "family (group), chosen" && adds.isEmpty(),
		      "three were not ticked, or are not said to be");
		press(1);
		CHECK(w.all_chosen() == QStringList({ "bob", "@family" }) && w.send_words() == "Send to 2", "one pressed again is still sent to");
		/* ONE TAKEN OUT, here as in the conversation. */
		CHECK(seen([&]() { return !w.row()->picture(beach).isNull() && !w.row()->picture(lake).isNull(); }) && !w.row()->edit_button(beach) && w.row()->take_button(lake),
		      "what was shared is not shown");
		CHECK(w.set_text("us at the lake"), "fixture: words");
		shots("share_several");
		w.row()->take_button(lake)->click();
		CHECK(w.shared().contains("2 files"), "one of several shared could not be taken out");

		/* NOT REACHED: kept for the one it did not reach, and nobody has it twice. */
		refuse_to = "family";
		adds.clear();
		CHECK(settled(w, w.send()) && adds.size() == 4 && adds[0].contains("message bob out") && adds[0].contains("beach.jpg words us%20at%20the%20lake")
		              && adds[1].contains("family") && adds[2].contains("bob") && adds[2].contains("plan.txt") && !adds[2].contains("words"),
		      "two files were not sent to each of two, the words with the first");
		CHECK(w.status() == "Sent to bob. Not sent to family (group): bob is not reachable" && w.all_chosen() == QStringList({ "@family" })
		              && w.shared().contains("2 files") && went.isEmpty() && w.send_words() == "Next",
		      "what one of two was not reached by was not said, or let go of");
		refuse_to.clear();
		adds.clear();
		press(0);
		CHECK(settled(w, w.send()) && adds.size() == 2 && adds[0].contains("family") && adds[0].contains("beach.jpg words us%20at") && adds[1].contains("family")
		              && went == "@family" && w.shared().isEmpty() && w.all_chosen().isEmpty() && w.status().startsWith("Sent beach.jpg, plan.txt to "),
		      "sent again for one it did not reach, a file went twice to who had it");

		/* WORDS PAST A FILE'S LINE go after it, and a name too long is shortened as elsewhere. */
		const QString named = dir.filePath(QString(70, 'n') + ".txt");
		CHECK(QFile::copy(plan, named) && w.set_files({ named }) && w.set_text(QString("long words ").repeated(30)), "fixture: long ones");
		press(0);
		press(1);
		adds.clear();
		CHECK(settled(w, w.send()) && adds.size() == 4 && adds[0].contains("nnn.txt") && !adds[0].contains("words") && adds[2].contains("long%20words"),
		      "words too long to go with a file did not go after it, or a long name was refused");

		/* OF WORDS IN SEVERAL LINES, those that went are not sent again, here or handed over. */
		QStringList lots;
		for (int i = 0; i < 40; i++)
			lots << QString(60, QLatin1Char('a' + i % 26));
		const QString page = lots.join(QLatin1Char('\n'));
		CHECK(!w.set_files({}) && w.set_text(page), "fixture: a page of words");
		press(0);
		press(2);
		adds.clear();
		CHECK(settled(w, w.send()) && adds.size() >= 6 && adds.size() % 2 == 0, "fixture: a page to each of two");
		const int each = (int)adds.size() / 2;
		CHECK(w.set_text(page), "fixture: the page again");
		press(0);
		press(2);
		adds.clear();
		refuse_at = 2;
		CHECK(settled(w, w.send()) && adds.size() == 2 + each && w.all_chosen() == QStringList({ "bob" }), "fixture: its second line refused for bob");
		refuse_at = 0;
		press(1);
		adds.clear();
		refuse_at = 2;
		CHECK(settled(w, w.send()) && adds.size() == 2 + each && w.all_chosen() == QStringList({ "bob" }), "fixture: refused once more");
		refuse_at = 0;
		opens = true;
		words.clear();
		CHECK(w.send() && given == QStringList({ "bob" }) && !words.isEmpty() && page.endsWith(words) && words.size() < page.size() - 900,
		      "the lines of a page that went, one each time, were sent again or put before them again");

		/* STOPPED AFTER ONE FILE EACH, and one of them chosen alone: only what they have not had. */
		CHECK(w.set_files({ beach, plan }) && w.set_text("hi"), "fixture: two files to two");
		press(0);
		press(2);
		adds.clear();
		stop_at_two = &w;
		const bool begun = w.send();
		CHECK(begun && seen([&]() { return !w.working(); }), "fixture: one file to each");
		stop_at_two = nullptr;
		CHECK(adds.size() == 2 && w.all_chosen().size() == 2, "fixture: stopped");
		press(2);
		given.clear();
		words = "none yet";
		CHECK(w.send() && given == QStringList({ "bob", plan }) && words.isEmpty(), "who had a file is given it again once chosen alone");
		/* ALL OF IT THERE. */
		CHECK(w.set_files({ beach }) && !w.set_text(QString()), "fixture: one file");
		press(0);
		press(2);
		adds.clear();
		refuse_to = "family";
		CHECK(settled(w, w.send()) && w.all_chosen() == QStringList({ "@family" }), "fixture: bob has it alone");
		refuse_to.clear();
		press(2);
		press(0);
		given.clear();
		CHECK(!w.send() && given.isEmpty() && w.status() == "All of it went to bob already." && w.shared().contains("beach.jpg"),
		      "a file was put before who has it");
		w.decline();

		/* A FINGER'S SIZES. */
		{
			fzn_test_touch finger;
			fzn_share_view t(node, nullptr);
			t.on_prepare([](const QString &, const QStringList &, const QString &) { return true; });
			t.resize(320, 560);
			t.show();
			CHECK(t.refresh() && t.set_files({ beach, plan }) && t.set_text("for you"), "fixture: shared on a phone");
			t.choose(0);
			t.choose(1);
			CHECK(seen([&]() { return !t.row()->picture(beach).isNull(); }), "fixture: shown");
			QCoreApplication::processEvents();
			if (const QString to = qEnvironmentVariable("FZN_SHOT_DIR"); !to.isEmpty())
				for (const QSize &size : { QSize(320, 560), QSize(640, 360) }) {
					t.resize(size);
					QCoreApplication::processEvents();
					(void)t.grab().save(QStringLiteral("%1/share_touch-%2.png").arg(to).arg(size.width()));
				}
			QListWidget *const rows = t.findChild<QListWidget *>();
			CHECK(rows->visualItemRect(rows->item(0)).height() >= 48 && t.row()->take_button(plan)->width() >= 48 && t.row()->take_button(plan)->height() >= 48
			              && t.minimumSizeHint().width() <= 320,
			      "a finger has no room on what was shared");
		}
	}
	CHECK(0, "deliberate");
	failures--;
	fzn_test_shot(&v, "share_view");
	if (failures) {
		fprintf(stderr, "gui share_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui share_view_test: all %d checks passed\n", checks);
	return 0;
}
