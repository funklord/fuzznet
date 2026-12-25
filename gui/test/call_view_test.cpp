/*
 * call_view_test -- calls, on a widget, sec 1142, against a scripted node
 * behind the ask callback: a call ringing in said with who and what kind,
 * answered, then hung up; Answer and Decline only for one ringing here; a
 * call begun to a contact; a call that rang in and went said as missed, one
 * declined said with why; and a node that does not answer.
 */

#include "../call_view.h"
#include "shot.h"

#include <QApplication>
#include <QPushButton>
#include <QListWidget>
#include <QCheckBox>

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

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (silent)
		return 0;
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
		return (size_t)snprintf(reply, cap, "ok 1 0 bob," BOB "\n");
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
		ring[0] = '\0';
		v.read_ring();
		if (more)
			more->setChecked(false);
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
