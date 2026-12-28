/* A machine moved out of one's own devices, sec 1883, from a scripted node: looked at,
 * what it alone has brought here, moved out, logged in to, taken back, and at last made to
 * let go of what it kept. */
#include "../apart_view.h"
#include "shot.h"

#include <QApplication>
#include <QElapsedTimer>
#include <QThread>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(ok, why) \
	do { \
		checks++; \
		if (!(ok)) { \
			failures++; \
			fprintf(stderr, "  FAIL apart_view_test.cpp:%d: %s\n", __LINE__, why); \
		} \
	} while (0)

#define ME "1111111111111111111111111111111111111111111111111111111111111111"
#define NAS "2222222222222222222222222222222222222222222222222222222222222222"
#define NEW "3333333333333333333333333333333333333333333333333333333333333333"
#define PHONE "5555555555555555555555555555555555555555555555555555555555555555"
#define ATTIC "4444444444444444444444444444444444444444444444444444444444444444"

static QStringList asked;
static bool fetched, left_it, let_in, visited, attic, refuses, nas_gone;
static int ending;

static QByteArray at_nas(const QByteArray &l)
{
	if (l == "fetch apart " ME)
		return refuses ? "denied remote/admin is not on there" : "ok";
	if (l == "get apart")
		return fetched ? "ok all " ME " 90" : "ok lacking " ME " 3 0:1:files,22:2:notes%20shared";
	if (l == "list apart 0")
		return "ok 2 0 fetch+file+ab12 remove+contact+" ME;
	if (l == "add apart" || l.startsWith("add apart FZI1:")) {
		left_it = true;
		return "ok " NEW " FZL1:DOOR";
	}
	return "error what is this";
}

static QByteArray at_new(const QByteArray &l)
{
	if (l == "get apart")
		return ending == 1 ? (ending++, QByteArray("ok ending 40 " NAS)) : ending ? QByteArray("ok none") : QByteArray("ok apart " NAS " " ME " 0");
	if (l == "remove apart") {
		left_it = false;
		return "ok";
	}
	if (l == "remove apart old") {
		ending = 1;
		return "ok";
	}
	return "error what is this";
}

static size_t node(void *, const char *line, char *reply, size_t cap)
{
	const QByteArray l(line);
	QByteArray r = "unsupported";

	asked << QString::fromUtf8(l);
	if (l.startsWith("rrpc line at ")) {
		const QByteArray host = l.mid(13, 64), what = l.mid(78);

		r = host == NAS && !left_it ? at_nas(what)
		    : host == NEW && left_it ? at_new(what)
		    : host == ATTIC          ? (what.startsWith("add invite") ? QByteArray("ok FZI1:BESIDE") : QByteArray("ok none"))
		                             : QByteArray("error the host did not answer");
		r = "ok " + r.replace("%", "%25").replace(" ", "%20");
	} else if (l == "get identity") {
		r = "ok " ME " " ME;
	} else if (l.startsWith("list sibling")) {
		r = nas_gone ? "ok 1 0 " PHONE ",10.0.0.4:4000,paired,3,phone" : "ok 1 0 " NAS ",10.0.0.2:4000,paired,3,nas";
	} else if (l.startsWith("list visited")) {
		QByteArrayList rows;

		if (visited)
			rows << NEW ",fuzznet:" ME ",10.0.0.2:4000,1797000000,nas";
		if (attic)
			rows << ATTIC ",fuzznet:" ME ",10.0.0.3:4000,1797000000,attic";
		r = "ok 0 " + QByteArray::number(rows.size()) + " 0" + (rows.isEmpty() ? QByteArray() : " " + rows.join(' '));
	} else if (l.startsWith("list visit ")) {
		r = visited ? "ok 0 1 0 " NEW ",fuzznet:" ME ",10.0.0.2:4000,in,config,1,1" : "ok 0 0 0";
	} else if (l == "fetch file ab12") {
		fetched = true;
		r = "ok";
	} else if (l == "grant request " NEW " nas") {
		let_in = true;
		r = "ok";
	} else if (l.startsWith("add visit FZL1:DOOR")) {
		visited = true;
		r = "ok " NEW;
	} else if (l == "remove visited " NEW) {
		visited = false;
		r = "ok";
	} else if (l.startsWith("set visited ") || l.startsWith("remove ")) {
		r = "ok";
	} else if (l.startsWith("revoke peer ")) {
		r = "ok " + l.mid(12) + " keeping nothing";
	} else if (l.startsWith("list root")) {
		r = "ok 1 1 " ME;
	}
	return (size_t)snprintf(reply, cap, "%s\n", r.constData());
}

/* THE VIEW'S OWN TIMER RUN, until `done` or fifteen seconds. */
template <typename F> static bool until(F done)
{
	QElapsedTimer t;

	for (t.start(); t.elapsed() < 15000;) {
		if (done())
			return true;
		QApplication::processEvents();
		QThread::msleep(10);
	}
	return false;
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_apart_view v(node, nullptr);

	v.resize(360, 400);
	v.show();
	CHECK(v.refresh() && v.machines() == QStringList{ "nas" } && v.places().size() == 1 && v.next_text() == "See whether it can move out",
	      "this person's other device is not offered");
	refuses = true;
	CHECK(v.next() && until([&] { return !v.busy(); }) && v.status().startsWith("Not moved: ") && v.status().contains("remote/admin"),
	      "why a machine will not say is not said");
	refuses = false;

	/* THE ONE CHOSEN GONE FROM ONE'S DEVICES, sec 2199: the next in the list is not
	 * chosen for it, nor is anything asked of that one. */
	nas_gone = true;
	asked.clear();
	CHECK(v.refresh() && v.machines() == QStringList{ "phone" } && v.next_text().isEmpty() && v.status().startsWith("\"nas\" is no longer among")
	              && !v.next() && asked.filter("at " PHONE).isEmpty(),
	      "the machine chosen went, and the button was for another");
	nas_gone = false;
	CHECK(v.refresh() && v.next_text().isEmpty(), "one more look chose a machine by itself");
	v.choose(0);

	/* LOOKED AT, and what it alone has brought here. */
	CHECK(v.next() && v.busy() && until([&] { return v.status().contains("Still only on nas"); }), "what is lacking is not said");
	CHECK(v.status().contains("files (1), notes shared (2)") && fetched, "what is lacking is not named, or not brought");
	fzn_test_shot(&v, "apart_view");
	CHECK(until([&] { return !v.busy(); }) && v.next_text() == "Move it out now" && !left_it && v.status().contains("has everything of yours"),
	      "it went unasked, or never could");
	CHECK(!asked.contains("remove contact " ME), "a machine had this device do what no machine should ask");

	/* READ AGAIN by the host, sec 2199: what was found stands. And the place it was
	 * to go to gone, it goes nowhere until one is chosen. */
	attic = true;
	CHECK(v.refresh() && v.next_text() == "Move it out now", "a page read again forgot that the machine is ready");
	v.set_beside(1);
	attic = false;
	CHECK(v.refresh() && v.status().startsWith("The place chosen, \"beside attic\", is no longer there") && !v.next() && !left_it,
	      "the place chosen went, and the machine was sent elsewhere");
	CHECK(v.refresh() && !v.next() && !left_it && v.status() == "Choose where it goes.", "one more look sent it elsewhere");
	v.set_beside(0);

	/* MOVED OUT: said yes to as a contact, logged in to, and the one now chosen. */
	CHECK(v.next() && left_it && v.busy(), "it did not go");
	CHECK(until([&] { return !v.busy(); }) && let_in && visited && v.status().startsWith("nas is on its own now"), "it is gone, and this person is not in");
	CHECK(v.machines() == QStringList({ "nas", "nas, where you log in" }) && v.has_left() && v.next_text().isEmpty(),
	      "the machine that left is not the one shown");

	/* TAKEN BACK, with nothing left of the one it was. */
	CHECK(v.take_back() && !left_it && !visited && asked.contains("remove contact " NEW) && v.machines() == QStringList{ "nas" },
	      "it is not back, or what it was is still listed");

	/* BESIDE ANOTHER, by a code of that one's, and no contact by itself. */
	attic = true;
	let_in = false;
	CHECK(v.refresh() && v.places() == QStringList({ "to a place of its own", "beside attic" }), "the other machine is no place to go");
	v.choose(0);
	CHECK(v.next() && until([&] { return !v.busy(); }), "looked at again");
	v.set_beside(1);
	CHECK(v.next() && asked.filter("add apart FZI1:BESIDE").size() == 1 && until([&] { return !v.busy(); }) && !let_in && v.has_left(),
	      "it did not go beside the other");

	/* THE LAST ACT, asked twice, and the old key out after it. */
	CHECK(!v.let_go() && !ending && v.status().startsWith("Press again"), "what it kept goes at one press");
	CHECK(v.let_go() && v.busy() && until([&] { return !v.busy(); }), "what it kept does not go");
	CHECK(v.status().contains("is gone, and the key it had is out") && asked.contains("revoke peer " NAS), "the key it had stays");
	CHECK(!v.has_left() && !v.take_back(), "there is a way back from that");
	printf("apart_view_test: %d checks, %d failure(s)\n", checks, failures);
	return failures != 0;
}
