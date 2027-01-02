/*
 * call_view_test -- calls, on a widget, sec 1142, against a scripted node
 * behind the ask callback: a call ringing in said with who and what kind,
 * answered, then hung up; Answer and Decline only for one ringing here; a
 * call begun to a contact; a call that rang in and went said as missed, one
 * declined said with why; and a node that does not answer.
 */

#include "../call_view.h"
#include "shot.h"
#include "picture_node.h"

#include <QApplication>
#include <QPushButton>
#include <QListWidget>
#include <QCheckBox>
#include <QComboBox>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                    \
	do {                                                                                 \
		checks++;                                                                    \
		if (!(cond)) {                                                               \
			failures++;                                                          \
			fprintf(stderr, "  FAIL call_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                            \
	} while (0)

#define BOB "b0b0000000000000000000000000000000000000000000000000000000000001"
#define IN "1111222233334444"
#define OUT "aaaabbbbccccdddd"

/* THE NODE'S CALLS: what `list call` says, and what `get call` says of one
 * that has ended. */
static char live[512];
static char ended_in[32] = "", ended_out[32] = "";
static char said[128];
static int silent;
/* HOW LONG A CALL RINGS HERE, sec 1717: "" set nowhere. */
static char ring[16];
static int ring_sets;

/* THE PAST CALLS, sec 2155: `past_n` of them, a missed one of a group's, one
 * made to bob with the camera, one of a stranger's, and then bob's, missed each
 * third. None is known to a node of before. */
#define CREW "c3e3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3"
#define NOBODY "9999999999999999999999999999999999999999999999999999999999999999"
#define NOW 1700005600u
static int past_n, past_asks;
static char rang[96];

static size_t past(unsigned from, char *reply, size_t cap)
{
	const unsigned shown = from >= (unsigned)past_n ? 0u : qMin(40u, past_n - from);
	size_t at = (size_t)snprintf(reply, cap, "ok %d %u %u", past_n, from, shown);

	past_asks++;
	for (unsigned i = from; i < from + shown; i++) {
		const unsigned at_s = i < 3 ? NOW - 60 - i * 86400 : NOW - 3 * 86400 - i * 60;
		if (i == 0)
			at += (size_t)snprintf(reply + at, cap - at, " %016x,in,1,missed,%u,0," BOB ",@" CREW, i + 1, at_s);
		else
			at += (size_t)snprintf(reply + at, cap - at, " %016x,%s,%d,%s,%u,%d,-,%s", i + 1, i == 1 ? "out" : "in", i == 1 ? 3 : 1,
			                       i == 1 ? "answered" : i % 3 ? "declined" : "missed", at_s, i == 1 ? 65 : 0,
			                       i == 2 ? NOBODY : BOB);
	}
	return at + (size_t)snprintf(reply + at, cap - at, "\n");
}

/* WHAT BOB IS CALLED here. */
static const char *bob_called = "bob";

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	unsigned from = 0;
	int used = 0;

	(void)ctx;
	if (silent)
		return 0;
	if (past_n && sscanf(line, "list call history from %u%n", &from, &used) == 1 && !line[used])
		return past(from, reply, cap);
	if (past_n && !strcmp(line, "list group 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 Crew,2," CREW ",0\n");
	if (past_n && !strncmp(line, "add call ", 9)) {
		snprintf(rang, sizeof rang, "%s", line + 9);
		return (size_t)snprintf(reply, cap, "ok " OUT "\n");
	}
	snprintf(said, sizeof said, "%s", line);
	if (!strcmp(line, "get schema call/ring"))
		return (size_t)snprintf(reply, cap, "ok call/ring,duration,estate+host,5,600,45s,-,-,rings\n");
	if (!strcmp(line, "get setting here call/ring"))
		return ring[0] ? (size_t)snprintf(reply, cap, "ok host 0 %s\n", ring)
		               : (size_t)snprintf(reply, cap, "ok absent\n");
	if (!strncmp(line, "set setting host call/ring ", 27)) {
		snprintf(ring, sizeof ring, "%s", line + 27);
		ring_sets++;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "remove setting host call/ring")) {
		ring[0] = '\0';
		ring_sets++;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "list call"))
		return (size_t)snprintf(reply, cap, "ok %s\n", live);
	if (!strcmp(line, "list contact 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 %s," BOB "\n", bob_called);
	if (!strcmp(line, "get call " IN))
		return (size_t)snprintf(reply, cap, ended_in[0] ? "ok ended %s\n" : "ok live\n", ended_in);
	if (!strcmp(line, "get call " OUT))
		return (size_t)snprintf(reply, cap, ended_out[0] ? "ok ended %s\n" : "ok live\n", ended_out);
	if (!strcmp(line, "set call " OUT " hangup")) {
		snprintf(live, sizeof live, "1 " IN ",up,3," BOB);
		snprintf(ended_out, sizeof ended_out, "ended");
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "set call " IN " answer")) {
		snprintf(live, sizeof live, "1 " IN ",up,3," BOB);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "set call " IN " hangup")) {
		snprintf(live, sizeof live, "0");
		snprintf(ended_in, sizeof ended_in, "ended");
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "add call bob audio")) {
		snprintf(live, sizeof live, "1 " OUT ",ringing-out,1," BOB);
		return (size_t)snprintf(reply, cap, "ok " OUT "\n");
	}
	if (!strcmp(line, "add call nobody audio"))
		return (size_t)snprintf(reply, cap, "error no such contact: nobody\n");
	/* ONE CONTACT WHOSE NAME HOLDS A COMMA, sec 2037: one escaped word. */
	if (!strcmp(line, "add call Berg%2c%20Ana audio"))
		return (size_t)snprintf(reply, cap, "error Berg, Ana is no contact whose host is reached\n");
	return (size_t)snprintf(reply, cap, "error no such thing\n");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_call_view v(node, nullptr);

	snprintf(live, sizeof live, "0");
	CHECK(v.refresh() && v.calls().isEmpty() && v.status() == "No call.", "no call was not said so");
	/* NOTHING BUT "No call.", sec 1809: no empty list, no greyed buttons. */
	CHECK(!v.findChild<QListWidget *>()->isVisibleTo(&v) && !v.findChild<QPushButton *>()->isVisibleTo(&v),
	      "with no call, an empty list and its buttons were shown");
	CHECK(!v.answer() && !v.hang_up(), "a call that is not there was answered or hung up");

	/* RINGING IN: said with who and what kind; answered, not hung up. */
	snprintf(live, sizeof live, "1 " IN ",ringing-in,3," BOB);
	CHECK(v.refresh() && v.calls() == QStringList({ "bob is calling (audio and video)" }),
	      "a call ringing in was not said with who and what kind");
	CHECK(v.findChild<QListWidget *>()->isVisibleTo(&v) && v.findChild<QPushButton *>()->isVisibleTo(&v),
	      "a call ringing did not show the list and its buttons");
	/* A VIEW WHOSE FIRST LOOK FINDS A CALL does not keep saying there is
	 * none: "No call." is the view's own words, not an answer (sec 1225). */
	{
		fzn_call_view fresh(node, nullptr);

		CHECK(fresh.refresh() && fresh.status().isEmpty() && v.status().isEmpty(),
		      "a call ringing was shown under \"No call.\"");
	}
	CHECK(!v.hang_up() && strncmp(said, "set ", 4), "a call ringing in was hung up rather than declined");
	/* ANSWERED OVER A CALL UP, sec 1997: the one up ends, or the one
	 * answered hears nobody. */
	snprintf(live, sizeof live, "2 " OUT ",up,1," BOB " " IN ",ringing-in,3," BOB);
	v.refresh();
	v.select(1);
	CHECK(v.answer() && v.calls() == QStringList({ "In a call with bob" })
	              && !strcmp(ended_out, "ended"),
	      "answering over a call up left the one up standing");
	ended_out[0] = '\0';
	CHECK(!v.answer() && !v.decline(), "a call already up was answered or declined again");
	CHECK(v.hang_up() && v.calls().isEmpty() && v.status() == "The call with bob ended: ended.",
	      "hanging up did not end the call, said");

	/* CALLING OUT, then the other end declines. */
	CHECK(v.call("bob", false) && v.calls() == QStringList({ "Calling bob..." }), "a call to bob was not begun");
	CHECK(!v.answer() && strncmp(said, "set ", 4), "a call ringing out was answered");
	/* NOT YET GOT THERE, sec 1997: said so, not as ringing. */
	snprintf(live, sizeof live, "1 " OUT ",ringing-out,1," BOB ",-,unreached");
	CHECK(v.refresh() && v.calls() == QStringList({ "Calling bob: not reached yet..." }),
	      "a ring out not yet reached was listed as though it rang there");
	snprintf(live, sizeof live, "0");
	snprintf(ended_out, sizeof ended_out, "declined");
	CHECK(v.refresh() && v.status() == "The call with bob ended: declined.", "a declined call was not said so");
	CHECK(!v.call("nobody", false) && v.status() == "no such contact: nobody", "a refused call was not said");
	CHECK(!v.call("Berg, Ana", false) && v.status() == "Berg, Ana is no contact whose host is reached",
	      "a contact whose name holds a comma was rung as two, not as one escaped word");

	/* A CALL OF SEVERAL, NO GROUP'S, sec 2054: who else it rings said,
	 * those who are no contact counted. */
	snprintf(live, sizeof live, "1 " IN ",ringing-in,1," BOB ",-,reached,"
	         "c1e0000000000000000000000000000000000000000000000000000000000001+2");
	ended_in[0] = '\0';
	CHECK(v.refresh() && v.calls() == QStringList({ "bob is calling you and 3 others (audio)" }),
	      "a call of several ringing here did not say who else it rings");
	snprintf(live, sizeof live, "0");
	ended_in[0] = '\0';
	v.refresh();

	/* THE CHOSEN CALL ENDED, ANOTHER LEFT, sec 2199: nothing is chosen, so that
	 * Hang up pressed for the one does not end the other. */
	{
		QPushButton *hang_up = nullptr, *decline = nullptr;

		for (QPushButton *b : v.findChildren<QPushButton *>()) {
			if (b->text() == "Hang up")
				hang_up = b;
			if (b->text() == "Decline")
				decline = b;
		}
		snprintf(live, sizeof live, "2 " OUT ",up,1," BOB " " IN ",ringing-in,1," BOB);
		CHECK(v.refresh() && hang_up && decline && hang_up->isEnabled(), "fixture: two calls, the first chosen");
		snprintf(live, sizeof live, "1 " IN ",ringing-in,1," BOB);
		CHECK(v.refresh() && v.calls().size() == 1 && !hang_up->isEnabled() && !decline->isEnabled() && v.refresh()
		              && !decline->isEnabled(),
		      "the chosen call ended, and another was chosen in its place");
		v.select(0);
		CHECK(decline->isEnabled() && v.refresh() && decline->isEnabled(), "the call left could not be chosen");
		snprintf(live, sizeof live, "0");
		v.refresh();
	}

	/* MISSED: rang in here and the caller gave up. */
	snprintf(live, sizeof live, "1 " IN ",ringing-in,1,-");
	ended_in[0] = '\0';
	CHECK(v.refresh() && v.calls() == QStringList({ "someone is calling (audio)" }),
	      "a call from nobody known was not said as someone");
	snprintf(live, sizeof live, "0");
	snprintf(ended_in, sizeof ended_in, "hung-up");
	CHECK(v.refresh() && v.status() == "Missed call from someone.", "a call that rang and went was not missed");

	/* HOW LONG A CALL RINGS HERE (sec 1717): read on opening, the default
	 * first and said; a time chosen, set for this host and shown; the
	 * default chosen again, cleared, not written as 45 s; a time set
	 * elsewhere that is not offered shown as itself. */
	{
		QCheckBox *more = nullptr;

		for (QCheckBox *c : v.findChildren<QCheckBox *>())
			if (c->text() == "More choices")
				more = c;
		if (more)
			more->setChecked(true);
		CHECK(more && v.ring_choices().value(0) == "Default (45 s)" && v.ring_chosen() == 0
		              && v.ring_choices().size() == 7,
		      "the ring choices were not read on opening, the default first and chosen");
		CHECK(v.choose_ring(4) && !strcmp(ring, "60s") && v.ring_chosen() == 4
		              && v.status() == "A call to you rings here for 60 s now.",
		      "a ring time chosen was not set for this host, shown and said");
		CHECK(v.ring_choices().value(0) == "Default (45 s)", "the default was said as the time chosen");
		CHECK(v.choose_ring(0) && !ring[0] && ring_sets == 2 && v.ring_chosen() == 0,
		      "the default chosen again was written as a value rather than cleared");
		snprintf(ring, sizeof ring, "25s");
		v.read_ring();
		CHECK(v.ring_choices().size() == 8 && v.ring_choices().value(v.ring_chosen()) == "25 s",
		      "a time set elsewhere was not shown as itself");
		CHECK(v.minimumSizeHint().width() <= 320, "the ring choices made the view wider than 320 px");
		fzn_test_shot(&v, "call_view_ring");
		/* NOT ANSWERED, sec 2199: the choices stand, at what is so. */
		silent = 1;
		for (QComboBox *c : v.findChildren<QComboBox *>())
			if (c->count() == 8)
				c->setCurrentIndex(2);
		(void)v.choose_ring(2);
		CHECK(v.ring_choices().size() == 8 && v.ring_choices().value(v.ring_chosen()) == "25 s",
		      "a node that did not answer took the ring choices away, or left one that was not kept");
		silent = 0;
		ring[0] = '\0';
		v.read_ring();
		if (more)
			more->setChecked(false);
	}

	/* EVERY PAST CALL IN ONE LIST, sec 2155. */
	{
		qputenv("TZ", "UTC");
		fzn_call_view p(node, nullptr);
		QListWidget *list = p.findChildren<QListWidget *>().value(1);
		QPushButton *back = nullptr, *open = nullptr;
		QString opened;

		for (QListWidget *l : p.findChildren<QListWidget *>())
			if (l->accessibleName() == "Past calls")
				list = l;
		for (QPushButton *b : p.findChildren<QPushButton *>()) {
			if (b->text() == "Call back")
				back = b;
			if (b->text() == "Open")
				open = b;
		}
		p.set_now(NOW);
		p.resize(320, 480);
		p.show();
		CHECK(p.refresh() && p.past().isEmpty() && !list->isVisible(), "a node of before has past calls, or its lack is in the way");
		past_n = 130;
		CHECK(p.refresh() && p.past().isEmpty(), "the past calls were asked for at every refresh");
		CHECK(p.refresh_past() && p.past().size() == 50 && list->isVisible(), qPrintable(QString::number(p.past().size())));
		CHECK(p.past().value(0) == "23:45  Missed call: bob called everyone in Crew" || p.past().value(0).contains("Crew"),
		      qPrintable(p.past().value(0)));
		CHECK(p.past().value(1).startsWith("Yesterday 23:45  ") && p.past().value(1).contains("bob") && p.past().value(1).contains("1:05"),
		      qPrintable(p.past().value(1)));
		CHECK(p.past().value(2).contains("someone"), qPrintable(p.past().value(2)));
		/* BY A NAME THAT RUNS TO THE LEFT, sec 2370, how long it took is after it and not before. */
		{
			const QString noa = QString::fromUtf8("נועה");
			const int asks = past_asks;

			bob_called = "נועה";
			fzn_call_view hers(node, nullptr);
			CHECK(hers.refresh() && hers.refresh_past() && hers.past().value(1).contains(QChar(0x2068) + noa + QChar(0x2069) + ", 1:05"),
			      qPrintable("how long a call took is not apart from her name: " + hers.past().value(1)));
			bob_called = "bob";
			past_asks = asks;
		}
		CHECK(list->item(0)->font().bold() && !list->item(1)->font().bold(), "a missed call does not stand out");
		CHECK(!back->isEnabled() && !p.call_back(), "with none chosen there is somebody to call back");
		/* THE GROUP'S, rung back as it rang: sound; bob's with the camera. */
		p.select_past(0);
		CHECK(back->isEnabled() && p.call_back() && !strcmp(rang, "@" CREW " audio"), rang);
		p.select_past(1);
		CHECK(p.call_back() && !strcmp(rang, BOB " both"), rang);
		p.select_past(2);
		CHECK(!back->isEnabled() && !p.call_back(), "a stranger can be called back by no name");
		/* ITS CONVERSATION, where a host opens them; a double click too, and it
		 * rings nobody. */
		CHECK(!open->isVisible() && !p.open_conversation(), "Open is offered with nothing to open it");
		p.on_open([&](const QString &c) { opened = c; });
		p.select_past(0);
		CHECK(open->isVisible() && p.open_conversation() && opened == "@Crew", qPrintable(opened));
		rang[0] = '\0';
		p.select_past(1);
		Q_EMIT list->itemActivated(list->item(1));
		CHECK(opened == "bob" && !rang[0], "a double click did not open the conversation, or rang");
		fzn_test_shot(&p, "call_view_past");
		/* OLDER ONES, the chosen one kept; and at the end no more of them. */
		/* WHOSE CALL IT WAS, by their face, sec 2232; a group's by its mark or its picture, and one of
		 * nobody known by a head. */
		{
			picture_node pictures;
			const auto on_row = [&](QListWidget *of, int row) {
				return of->item(row) ? of->item(row)->icon().pixmap(of->iconSize()).toImage() : QImage();
			};
			const auto middle = [](const QImage &i) { return i.isNull() ? QColor() : i.pixelColor(i.width() * 3 / 4, i.height() / 2); };
			auto *now = p.findChild<QListWidget *>();
			char had[sizeof live];

			CHECK(!on_row(list, 0).isNull() && !on_row(list, 1).isNull() && on_row(list, 0) != on_row(list, 1)
			              && on_row(list, 2) != on_row(list, 1),
			      "a group's past call, bob's and somebody's look the same");
			pictures.add(QByteArray::fromHex(BOB), picture_bytes(QColor(0, 90, 0)));
			/* AND THE GROUP'S OWN, sec 2265, which an admin gave it. */
			pictures.add(QByteArray::fromHex(CREW), picture_bytes(QColor(120, 0, 0)));
			p.answer_binary(picture_node::answer, &pictures);
			p.picture_event("bob");
			CHECK(picture_until([&]() { return middle(on_row(list, 1)) == QColor(0, 90, 0); }), "bob's picture is not on his past call");
			CHECK(middle(on_row(list, 0)) == QColor(120, 0, 0), "a group's call has not the group's picture");
			memcpy(had, live, sizeof had);
			snprintf(live, sizeof live, "1 " IN ",ringing-in,3," BOB);
			CHECK(p.refresh() && now != list && now->count() == 1 && middle(on_row(now, 0)) == QColor(0, 90, 0),
			      "bob rings, and his face is not on the call");
			fzn_test_shot(&p, "call_view_faces");
			/* ONE WHO IS NO CONTACT, by what they call themselves, sec 2267. */
			{
				const QByteArray zed(32, '\x57');

				pictures.call(zed, "Zed");
				p.picture_event("zed");
				snprintf(live, sizeof live, "1 " IN ",ringing-in,3,%s", zed.toHex().constData());
				CHECK(picture_until([&]() { return p.refresh() && now->count() == 1 && now->item(0)->text().startsWith("~Zed is calling"); }),
				      "a stranger rings, and what they call themselves is not said");
			}
			memcpy(live, had, sizeof live);
			(void)p.refresh();
		}
		CHECK(p.older() && p.past().size() == 100 && list->currentRow() == 1, "older calls were not shown, or the choice went");
		CHECK(p.older() && p.past().size() == 130 && !p.older(), qPrintable(QString::number(p.past().size())));
		/* THE MISSED ALONE. */
		p.set_missed_only(true);
		CHECK(p.past().size() == 44 && p.past().filter("issed").size() == 44 && list->currentRow() == -1,
		      qPrintable(QString::number(p.past().size())));
		p.set_missed_only(false);
		CHECK(p.past().size() == 130, "the others did not come back");
		CHECK(p.minimumSizeHint().width() <= 320, "the past calls made the view wider than 320 px");
		silent = 1;
		CHECK(!p.refresh_past() && p.past().size() == 130, "a node that does not answer took the past calls away");
		silent = 0;
		past_n = 0;
	}

	fzn_test_shot(&v, "call_view");
	silent = 1;
	CHECK(!v.refresh() && v.status() == "The node did not answer.", "a silent node was not said so");

	/* NO WIDER THAN A 320 px SCREEN, sec 1503: a phone's cover screen. */
	CHECK(v.minimumSizeHint().width() <= 320, "the view is wider than a 320 px cover screen");
	if (failures) {
		fprintf(stderr, "gui call_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui call_view_test: all %d checks passed\n", checks);
	return 0;
}
