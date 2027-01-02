/*
 * call_bar_test -- one line for the call that matters, fuzznet sec 1238,
 * against a scripted node: hidden with no call; a call ringing here said
 * with Answer and Decline; answered, how long it has run, Mute and Hang
 * up, and its sound carried; muted; hung up, its ending said with how long
 * it ran, then gone; a call missed and one declined said as a person
 * would; and of two calls, the one ringing here shown.
 */
#include "../call_bar.h"
#include "../call_audio.h"
#include "../call_going.h"
#include "../call_people.h"
#include "../call_video.h"
#include "../contrast.h"
#include "../face.h"
#include "../hush.h"
#include "../menu_exec.h"
#include "../rpc_ask.h"
#include "font_scale.h"
#include "shot.h"
#include "picture_node.h"

#include <QApplication>
#include <QColor>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QImage>
#include <QLabel>
#include <QMenu>
#include <QPainter>
#include <QVBoxLayout>
#include <QList>
#include <QPushButton>

#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int checks, failures;

#define CHECK(cond, what)                                                                   \
	do {                                                                                \
		checks++;                                                                   \
		if (!(cond)) {                                                              \
			failures++;                                                         \
			fprintf(stderr, "  FAIL call_bar_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                           \
	} while (0)

#define BOB "b0b0000000000000000000000000000000000000000000000000000000000001"
#define IN "1111222233334444"
#define OUT "aaaabbbbccccdddd"
#define NOW 1700000000u
#define CLEO "c1e0000000000000000000000000000000000000000000000000000000000001"
#define SECOND "5555666677778888"
#define CABIN "cab1000000000000000000000000000000000000000000000000000000000001"
#define BART "ba70000000000000000000000000000000000000000000000000000000000001"

static char live[512] = "0";
static int listed; /* `list call` asked */
static char ended_in[32] = "", ended_out[32] = "", ended_second[32] = "";
static int second_up; /* cleo's call, answered over bob's */
static int out_hung; /* the ring out, hung up to answer */
/* EVERY ANSWER, DECLINE AND HANG UP REFUSED, or not answered (sec 2028). */
static int respond_refused, respond_silent;
/* THE OTHER END'S PHONE HAS TAKEN ITS SOUND (sec 2105): its word listed. */
static int away_word;
/* THE CALL ENDED AT THE NODE, its frames refused so (sec 2109). */
static int frames_over;

/* DO NOT DISTURB, sec 2288: holding, and whose conversation was asked about. */
static int keeps_quiet;
static char quiet_of[64];

static int numbers_compared;

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (!strncmp(line, "get quiet ", 10)) {
		snprintf(quiet_of, sizeof quiet_of, "%s", line + 10);
		return keeps_quiet ? (size_t)snprintf(reply, cap, "ok hand 0 0 0 0 0 0 0\n") : 0u;
	}
	/* THE ONE THIS USER COMPARED NUMBERS WITH, sec 2410. */
	if (!strncmp(line, "get contact-check ", 18))
		return (size_t)snprintf(reply, cap, "ok 012345678901234567890123456789012345678901234567890123456789 %s\n",
		                        numbers_compared && !strcmp(line + 18, BOB) ? "1797000000" : "0");
	if (!strcmp(line, "list call") && ++listed)
		return (size_t)snprintf(reply, cap, "ok %s\n", live);
	if (!strcmp(line, "list contact 0"))
		return (size_t)snprintf(reply, cap, "ok 3 0 bob," BOB " cleo," CLEO " Bartholomew_Featherstonehaugh," BART "\n");
	if (!strcmp(line, "list group 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 cabin,3," CABIN ",0\n");
	if (!strncmp(line, "set call ", 9) && respond_silent)
		return 0;
	if (!strncmp(line, "set call ", 9) && respond_refused)
		return (size_t)snprintf(reply, cap, "error no such call\n");
	if (!strcmp(line, "get call " IN))
		return (size_t)snprintf(reply, cap, ended_in[0] ? "ok ended %s\n" : "ok live\n", ended_in);
	if (!strcmp(line, "get call " OUT))
		return (size_t)snprintf(reply, cap, ended_out[0] ? "ok ended %s\n" : "ok live\n", ended_out);
	if (!strcmp(line, "set call " IN " answer")) {
		snprintf(live, sizeof live, "1 " IN ",up,1," BOB);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "get call " SECOND))
		return (size_t)snprintf(reply, cap, ended_second[0] ? "ok ended %s\n" : "ok live\n", ended_second);
	/* CLEO'S CALL ANSWERED OVER BOB'S: both up until bob's is hung up. */
	if (!strcmp(line, "set call " SECOND " answer")) {
		second_up = 1;
		snprintf(live, sizeof live, "2 " IN ",up,1," BOB " " SECOND ",up,1," CLEO);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "set call " SECOND " hangup")) {
		second_up = 0;
		snprintf(live, sizeof live, "0");
		snprintf(ended_second, sizeof ended_second, "ended");
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "set call " OUT " hangup")) {
		out_hung++;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "set call " IN " hangup")) {
		snprintf(live, sizeof live, second_up ? "1 " SECOND ",up,1," CLEO : "0");
		snprintf(ended_in, sizeof ended_in, "ended");
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strncmp(line, "add frame ", 10) && frames_over)
		return (size_t)snprintf(reply, cap, "error the call ended: hung-up\n");
	/* THE CALL'S SOUND, while it is up: frames taken, none to give. */
	if (!strncmp(line, "add frame ", 10))
		return (size_t)snprintf(reply, cap, "ok sent\n");
	if (!strncmp(line, "list frame ", 11) && away_word)
		return (size_t)snprintf(reply, cap, "ok 1 0 4,0,0,0,1,01\n");
	if (!strncmp(line, "list frame ", 11))
		return (size_t)snprintf(reply, cap, "ok 0 0\n");
	/* RUNG FROM THIS WINDOW (sec 1491): carol, whom the node names no user
	 * for; dave, refused. */
	if (!strcmp(line, "add call carol both")) {
		snprintf(live, sizeof live, "1 " OUT ",ringing-out,3");
		return (size_t)snprintf(reply, cap, "ok " OUT "\n");
	}
	if (!strcmp(line, "add call dave audio"))
		return (size_t)snprintf(reply, cap, "error no such contact\n");
	return (size_t)snprintf(reply, cap, "error no such thing\n");
}

/* A CALL OF SEVERAL, sec 2350, at a node of its own: who is in it, what it is told, and the one
 * that goes on without this user. */
struct several {
	QStringList people, told;
	QString going;   /* the standing call, as listed */
	QString others;  /* other calls listed beside it */
	bool up = true, refuses = false, misses = false, leaves_unsaid = false;
	int names = 0; /* how often the contacts were asked for */
	int muted = -1;  /* who says they are muted */
	QString ended = QStringLiteral("left");
	QString carrier; /* who carries it, as listed; a node from before refuses */
};

static QString several_key(int i) { return QStringLiteral("%1").arg(i + 1, 2, 10, QLatin1Char('0')).repeated(32); }

static size_t several_node(void *ctx, const char *line, char *reply, size_t cap)
{
	several *s = static_cast<several *>(ctx);
	static const char *const NAMES[] = { "ada", "bo", "cy", "dan", "eve", "fay", "gus", "hal", "ida", "jo" };
	const QString l = QString::fromUtf8(line);
	QString out = QStringLiteral("error no such thing");

	if (s->misses && l.endsWith(" people"))
		return 0;
	s->names += l == "list contact 0";
	if (l == "list call") {
		const QString own = s->up ? QStringLiteral(IN ",up,3,%1," CABIN).arg(several_key(0)) : QString();
		const QStringList all = QStringList({ own, s->others }).filter(QStringLiteral(","));
		out = QStringLiteral("ok %1 %2").arg(all.size()).arg(all.join(QLatin1Char(' ')));
	} else if (l == "list call standing") {
		out = QStringLiteral("ok %1 %2").arg(s->going.isEmpty() ? 0 : 1).arg(s->going);
	} else if (l == "get call " IN " people") {
		out = QStringLiteral("ok %1 %2").arg(s->people.size()).arg(s->people.join(QLatin1Char(' ')));
	} else if (l == "get call " IN " carrier") {
		if (!s->carrier.isEmpty())
			out = QStringLiteral("ok %1").arg(s->carrier);
	} else if (l.startsWith("get call ")) {
		out = QStringLiteral("ok ended %1").arg(s->ended);
	} else if (l == "get identity") {
		out = QStringLiteral("ok %1 %2").arg(several_key(9), several_key(9));
	} else if (l == "list contact 0") {
		out = QStringLiteral("ok 10 0");
		for (int i = 0; i < 10; i++)
			out += QStringLiteral(" %1,%2").arg(QLatin1String(NAMES[i]), several_key(i));
	} else if (l == "list group 0") {
		out = QStringLiteral("ok 1 0 cabin,3," CABIN ",0");
	} else if (l.startsWith("set call ")) {
		s->told << l.mid(9);
		if (s->leaves_unsaid && l.endsWith(" leave"))
			return 0;
		out = s->refuses ? QStringLiteral("error they are in the call") : QStringLiteral("ok");
		if (!s->refuses && l == "set call " IN " answer") {
			s->up = true;
			s->going.clear();
		} else if (!s->refuses && (l == "set call " IN " leave" || l == "set call " IN " hangup"))
			s->up = false;
	} else if (l.startsWith("add frame ")) {
		out = QStringLiteral("ok sent");
	} else if (l.startsWith("list frame ")) {
		out = s->muted < 0 ? QStringLiteral("ok 0 0") : QStringLiteral("ok 1 0 4,0,0,0,1,02,%1").arg(s->muted);
	}
	return (size_t)snprintf(reply, cap, "%s\n", out.toUtf8().constData());
}

/* AS `w` BY `h`, to be looked at. */
static void several_shot(QWidget *w, int across, int down, const char *name)
{
	const char *dir = getenv("FZN_SHOT_DIR");

	w->show();
	/* TWICE, as a layout for a phone wants less width than the one it takes over from. */
	for (int i = 0; i < 2; i++) {
		w->resize(across, down);
		for (int j = 0; j < 8; j++)
			QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
	}
	if (dir && *dir)
		(void)w->grab().save(QStringLiteral("%1/%2-%3x%4.png").arg(QString::fromUtf8(dir), QString::fromUtf8(name)).arg(across).arg(down));
}

/* A CAMERA'S PICTURE, of somebody before a wall. */
static QImage several_camera(int i)
{
	QImage out(320, 240, QImage::Format_RGB32);

	out.fill(QColor::fromHsl(i * 37 % 360, 90, 120));
	QPainter p(&out);
	p.setBrush(QColor(230, 200, 170));
	p.drawEllipse(110, 50, 100, 120);
	p.drawEllipse(70, 180, 180, 120);
	return out;
}

/* THE GROUND A BUTTON IS DRAWN ON, beside its words at three heights: the one its white words read
 * worst on. Of the pixels, as the style shaded the colour its sheet named by a third. */
static QColor ground_of(QPushButton *b)
{
	const QImage drawn = b->grab().toImage();
	QColor worst(Qt::black);

	for (const int y : { 8, drawn.height() / 2, drawn.height() - 9 })
		if (fzn_contrast(drawn.pixelColor(12, y), Qt::white) < fzn_contrast(worst, Qt::white))
			worst = drawn.pixelColor(12, y);
	return worst;
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);

	fzn_call_audio::set_test_no_devices();
	/* A NODE THAT CANNOT LIST CALLS (sec 1513): nothing offered. */
	{
		fzn_call_bar dumb([](void *, const char *, char *reply, size_t cap) -> size_t {
			return (size_t)snprintf(reply, cap, "error no such thing\n");
		}, nullptr);
		CHECK(dumb.buttons().isEmpty(), "a bar over a node that lists no calls offered its buttons");
	}
	fzn_call_bar bar(node, nullptr);

	/* A DESKTOP'S WIDTH: the bar shows itself, here a window of its own,
	 * which would otherwise be as narrow as its words -- a phone's layout
	 * (sec 2101), tried on its own below. */
	bar.resize(900, 120);
	bar.audio()->set_test_io([](int16_t *, size_t) { return (size_t)0; }, [](const int16_t *, size_t) {});
	bar.set_now(NOW);
	CHECK(bar.refresh() && bar.isHidden() && bar.said().isEmpty(), "the bar showed with no call");

	/* WHO THIS USER COMPARED NUMBERS WITH, sec 2410, said so as they ring and as they talk; in a
	 * group's call nobody is. */
	{
		fzn_call_bar own(node, nullptr);

		own.audio()->set_test_io([](int16_t *, size_t) { return (size_t)0; }, [](const int16_t *, size_t) {});
		own.set_now(NOW);
		numbers_compared = 1;
		snprintf(live, sizeof live, "1 " IN ",ringing-in,1," BOB);
		CHECK(own.refresh() && own.said() == "bob (checked) is calling you (audio)" && own.who() == "bob",
		      qPrintable("one who was checked rings as " + own.said()));
		fzn_test_shot(&own, "call_bar_checked");
		snprintf(live, sizeof live, "1 " IN ",up,1," BOB);
		CHECK(own.refresh() && own.said().startsWith("In a call with bob (checked) (audio), "), qPrintable("and is talked to as " + own.said()));
		snprintf(live, sizeof live, "1 " IN ",ringing-in,1," CLEO);
		CHECK(own.refresh() && own.said() == "cleo is calling you (audio)", qPrintable("one who was not rings as " + own.said()));
		numbers_compared = 0;
		snprintf(live, sizeof live, "0");
		(void)own.refresh();
	}

	/* RINGING HERE: who, and Answer and Decline. */
	int held = 0; /* what plays, sec 2321 */
	fzn_hush_add(&held, [&held]() { held++; });
	CHECK(bar.refresh() && held == 0, "what plays was held for no call");
	snprintf(live, sizeof live, "1 " IN ",ringing-in,3," BOB);
	/* HEARD, sec 2450: who cannot see the bar was told of nobody calling. */
	fzn_test_heard().clear();
	CHECK(bar.refresh() && !bar.isHidden() && bar.said() == "bob is calling you (audio and video)"
	              && bar.buttons() == QStringList({ "Decline", "Answer" }),
	      "a call ringing here was not said with Answer and Decline");
	CHECK(bar.who() == "bob" && bar.is_video(), "the call ringing was not said to be with bob, on video");
	(void)bar.refresh();
	CHECK(fzn_test_heard() == QStringList({ "bob is calling you (audio and video)" }),
	      qPrintable("a call that rings was heard as " + fzn_test_heard().join(" | ")));

	CHECK(held == 1 && bar.refresh() && held == 1, "what plays was not held, once, for a call that rings");
	fzn_hush_remove(&held);

	/* ANSWERED: how long, Mute and Hang up, and its sound carried. */
	CHECK(bar.answer() && bar.said() == "In a call with bob (audio), 0:00." && bar.buttons() == QStringList({ "Mute", "Hang up" })
	              && bar.audio()->running() && bar.audio()->id() == IN,
	      "an answered call was not shown up with Mute and Hang up, its sound carried");
	/* EACH SECOND, NOTHING ASKED (sec 1262): the bar ticks itself. */
	{
		const int asked = listed;

		bar.set_now(NOW + 7u);
		bar.tick();
		CHECK(bar.said() == "In a call with bob (audio), 0:07." && listed == asked,
		      "a call up did not say its time each second without asking the node");
	}
	bar.set_now(NOW + 42u);
	CHECK(bar.refresh() && bar.said() == "In a call with bob (audio), 0:42.", "a call up did not say how long it has run");
	/* BOB'S PHONE TAKES HIS SOUND, sec 2105: said on the bar while he says
	 * so, and gone a few seconds after he stops. */
	away_word = 1;
	bar.audio()->tick(1000);
	bar.tick();
	CHECK(bar.said().startsWith("In a call with bob (audio), 0:42. bob's phone has taken the call's sound"),
	      "the other end's sound taken by its phone was not said on the bar");
	away_word = 0;
	bar.audio()->tick(1000 + 3000);
	bar.tick();
	CHECK(bar.said() == "In a call with bob (audio), 0:42.", "the other end was still said away after it stopped saying so");
	bar.set_muted(true);
	CHECK(bar.audio()->muted() && bar.buttons() == QStringList({ "Unmute", "Hang up" }),
	      "Mute did not mute the call's sound, or its button did not offer Unmute");
	/* NAMED, for a host or a test (sec 1491). */
	CHECK(bar.objectName() == "call_bar" && bar.findChild<QPushButton *>("call_bar_mute")
	              && bar.findChild<QPushButton *>("call_bar_hangup") && bar.findChild<QPushButton *>("call_bar_answer")
	              && bar.findChild<QPushButton *>("call_bar_decline") && bar.findChild<QPushButton *>("call_bar_camera"),
	      "the bar's widgets were not named for a host to find");
	/* WHY IT ENDED, TO THE HOST'S LOG (sec 1491). */
	QStringList logged;
	bar.on_log([&logged](const QString &line) { logged << line; });

	/* HUNG UP: said with how long it ran, then gone. */
	CHECK(bar.hang_up() && bar.said() == "Call with bob ended, 0:42." && !bar.isHidden() && !bar.audio()->running(),
	      "a call hung up was not said ended with how long it ran, or its sound went on");
	CHECK(logged == QStringList({ "The call with bob ended: ended (0:42)." }),
	      "the call's ending and its reason were not told the host's log");
	bar.set_now(NOW + 42u + FZN_CALL_BAR_ENDED_S);
	CHECK(bar.refresh() && bar.isHidden(), "the ending was still said past its few seconds");

	/* REFUSED, OR NOT ANSWERED, sec 2028: Answer, Decline and Hang up said so,
	 * and a call hung up here carries no sound whatever the node answered --
	 * nor again at the next refresh, while the node still lists it. */
	ended_in[0] = '\0';
	snprintf(live, sizeof live, "1 " IN ",ringing-in,1," BOB);
	bar.refresh();
	respond_refused = 1;
	CHECK(!bar.answer() && bar.said().startsWith("Could not answer the call: no such call"),
	      "an answer refused said nothing");
	CHECK(!bar.decline() && bar.said().startsWith("Could not decline the call: no such call"),
	      "a decline refused said nothing");
	CHECK(bar.refresh() && bar.said().startsWith("Could not decline the call") && bar.said().contains("bob is calling you"),
	      "a refusal was gone at the next refresh, or the ring no longer said");
	respond_refused = 0;
	CHECK(bar.answer() && bar.audio()->running(), "fixture: the call answered and its sound carried");
	respond_refused = 1;
	CHECK(!bar.hang_up() && !bar.audio()->running() && bar.said().contains("no such call")
	              && bar.said().contains("microphone"),
	      "a hang up refused left the microphone on, or said nothing");
	CHECK(bar.refresh() && !bar.audio()->running() && bar.said().contains("microphone"),
	      "the sound of a call hung up came back with the next refresh, as the node still listed it");
	respond_refused = 0;
	respond_silent = 1;
	CHECK(!bar.hang_up() && !bar.audio()->running() && bar.said().contains("did not answer"),
	      "a hang up the node did not answer for was not said");
	respond_silent = 0;
	CHECK(bar.hang_up() && !bar.audio()->running(), "a call hung up again when the node took it was not ended");
	bar.set_now(NOW + 42u + 2u * FZN_CALL_BAR_ENDED_S);
	CHECK(bar.refresh() && bar.isHidden(), "fixture: the bar hidden again");

	/* MISSED, AND DECLINED, as a person says them -- a missed one told the
	 * host once, for its notice (sec 1262). */
	QStringList missed;
	bar.on_missed([&missed](const QString &who, bool video) { missed << who + (video ? " video" : " sound"); });
	snprintf(live, sizeof live, "1 " IN ",ringing-in,1," BOB);
	ended_in[0] = '\0';
	bar.refresh();
	snprintf(live, sizeof live, "0");
	snprintf(ended_in, sizeof ended_in, "no-answer");
	CHECK(bar.refresh() && bar.said() == "Missed call from bob." && logged.last() == "Missed call from bob: not answered.",
	      "a call missed was not said as missed, or its reason not logged");
	CHECK(bar.refresh() && missed == QStringList({ "bob sound" }), "a missed call was not told the host once, with who");
	snprintf(live, sizeof live, "1 " OUT ",ringing-out,1," BOB);
	CHECK(bar.refresh() && bar.said() == "Calling bob (audio)..." && bar.buttons() == QStringList({ "Hang up" }),
	      "a call ringing out was not said with Hang up");
	snprintf(live, sizeof live, "0");
	snprintf(ended_out, sizeof ended_out, "declined");
	CHECK(bar.refresh() && bar.said() == "bob declined.", "a call declined was not said as declined");
	/* RUNG FROM HERE (sec 1491): the node names no user, and the bar says
	 * whom this window rang, with what; one refused, said to the log. */
	ended_out[0] = '\0';
	CHECK(bar.ring("carol", FZN_RPC_AUDIO | FZN_RPC_VIDEO) && bar.said() == "Calling carol (audio and video)..."
	              && logged.last() == "Calling carol",
	      "a call rung here did not name whom it rang");
	CHECK(!bar.ring("dave", FZN_RPC_AUDIO) && logged.last().startsWith("dave was not called: "),
	      "a ring refused was not told the log");

	/* NOT REACHED, sec 1997: a ring out no end has said rings there is said
	 * so, and ended so, not "Calling bob..." until "did not answer". */
	snprintf(live, sizeof live, "1 " OUT ",ringing-out,1," BOB ",-,unreached");
	ended_out[0] = '\0';
	CHECK(bar.refresh() && bar.said() == "Calling bob (audio): not reached yet...",
	      "a ring out not yet reached was said as though it rang there");
	snprintf(live, sizeof live, "1 " OUT ",ringing-out,1," BOB ",-,reached");
	CHECK(bar.refresh() && bar.said() == "Calling bob (audio)...", "a ring out reached was not said as ringing");
	snprintf(live, sizeof live, "1 " OUT ",ringing-out,1," BOB ",-,unreached");
	bar.refresh();
	snprintf(live, sizeof live, "0");
	snprintf(ended_out, sizeof ended_out, "unreachable");
	CHECK(bar.refresh() && bar.said() == "bob could not be reached.", "a ring never reached did not end said so");
	/* CROSSED, sec 1997: a ring ended for one rung the other way at once is
	 * nothing to say, the call they have being up -- logged only. */
	snprintf(live, sizeof live, "1 " OUT ",ringing-out,1," BOB);
	ended_out[0] = '\0';
	bar.set_now(NOW + 100u);
	bar.refresh();
	snprintf(live, sizeof live, "0");
	snprintf(ended_out, sizeof ended_out, "crossed");
	CHECK(bar.refresh() && bar.said().isEmpty() && bar.isHidden()
	              && logged.last() == "The call with bob joined the one rung the other way at the same moment.",
	      "a ring crossed by one the other way was said as ended, or not logged");
	/* AN END GONE, sec 1997: "ended -- ended" for a node killed mid-call. */
	snprintf(live, sizeof live, "1 " IN ",up,1," BOB);
	ended_in[0] = '\0';
	fzn_test_heard().clear();
	bar.refresh();
	bar.set_now(NOW + 133u);
	bar.refresh();
	snprintf(live, sizeof live, "0");
	snprintf(ended_in, sizeof ended_in, "gone");
	CHECK(bar.refresh() && bar.said() == "Call with bob lost after 0:33: their end went away.",
	      "a call whose other end went was not said so");
	(void)bar.refresh();
	CHECK(fzn_test_heard() == QStringList({ "In a call with bob.", "Call with bob lost after 0:33: their end went away." }),
	      qPrintable("a call, its seconds growing, was heard as " + fzn_test_heard().join(" | ")));

	/* FROM ONE KEPT QUIET, sec 2288: shown, and answered from the bar, with the host not told that
	 * it rings and no screen taken; the group's own word asked for a group's call; and one that
	 * rings aloud beside it is the one shown. */
	{
		int told = 0;

		snprintf(live, sizeof live, "0");
		(void)bar.refresh();
		bar.on_ringing([&told](bool on) { told += on; });
		bar.set_screen(true);
		keeps_quiet = 1;
		snprintf(live, sizeof live, "1 " IN ",ringing-in,1," BOB);
		CHECK(bar.refresh() && bar.said() == "bob is calling you (audio)" && bar.buttons().contains("Answer") && !told && !bar.screen()
		              && !strncmp(quiet_of, BOB, 48),
		      "a call from one kept quiet rang, or was not shown");
		keeps_quiet = 0;
		snprintf(live, sizeof live, "2 " IN ",ringing-in,1," BOB " " SECOND ",ringing-in,1," CLEO);
		CHECK(bar.refresh() && bar.who() == "cleo" && told == 1 && bar.screen(), "one that rings was not shown before one kept quiet");
		snprintf(live, sizeof live, "0");
		(void)bar.refresh();
		keeps_quiet = 1;
		snprintf(live, sizeof live, "1 " IN ",ringing-in,1," BOB "," CABIN);
		CHECK(bar.refresh() && told == 1 && !strncmp(quiet_of, CABIN, 48), "a group's call was not asked about as the group's");
		keeps_quiet = 0;
		snprintf(live, sizeof live, "0");
		(void)bar.refresh();
		bar.on_ringing(nullptr);
		bar.set_screen(false);
		bar.set_now(NOW + 100000u);
		(void)bar.refresh();
	}
	/* A GROUP'S CALL, sec 1984: said as the group's, ringing, up, ended and
	 * missed -- rung as bob's alone, each member heard somebody the bar did
	 * not name. */
	snprintf(live, sizeof live, "1 " IN ",ringing-in,1," BOB "," CABIN);
	ended_in[0] = '\0';
	CHECK(bar.refresh() && bar.said() == "bob is calling everyone in cabin (audio)" && bar.group() == "cabin",
	      "a group's call ringing here was not said as the group's");
	CHECK(bar.answer() && bar.said() == "In a call in cabin (audio), 0:00.", "a group's call up was not said as the group's");
	CHECK(bar.hang_up() && bar.said() == "Call in cabin ended, 0:00."
	              && logged.last() == "The call in cabin ended: ended (0:00).",
	      "a group's call ended was not said as the group's");
	snprintf(live, sizeof live, "1 " IN ",ringing-in,1," BOB "," CABIN);
	ended_in[0] = '\0';
	bar.refresh();
	snprintf(live, sizeof live, "0");
	snprintf(ended_in, sizeof ended_in, "no-answer");
	CHECK(bar.refresh() && bar.said() == "Missed call from bob in cabin." && missed.last() == "bob in cabin sound",
	      "a group's call missed was not said, or told the host, as the group's");
	/* A CALL OF SEVERAL, NO GROUP'S, sec 2054: who else it rings said, by
	 * name where a contact, counted where not -- told nothing, each one rung
	 * read "bob is calling you". */
	snprintf(live, sizeof live, "1 " IN ",ringing-in,1," BOB ",-,reached," CLEO "+1");
	ended_in[0] = '\0';
	CHECK(bar.refresh() && bar.said() == "bob is calling you, cleo and someone else (audio)"
	              && bar.others() == "you, cleo and someone else" && bar.group().isEmpty(),
	      "a call of several ringing here did not say who else it rings");
	snprintf(live, sizeof live, "1 " OUT ",ringing-out,1," BOB ",-,reached," CLEO);
	ended_out[0] = '\0';
	CHECK(bar.refresh() && bar.said() == "Calling bob and cleo (audio)...",
	      "a call of several rung here did not say whom it rings");
	snprintf(live, sizeof live, "1 " OUT ",ringing-out,1," BOB "," CABIN);
	ended_out[0] = '\0';
	CHECK(bar.refresh() && bar.said() == "Calling everyone in cabin (audio)...",
	      "a group's call rung here was not said as calling everyone in it");

	/* A SECOND RINGING OVER A CALL UP, fuzzypickles' media walk: both
	 * said, the one up still carried with Mute and Hang up beside it, and
	 * Answer saying -- and doing -- that it ends the one up; the focus,
	 * on Answer as it hides, goes to Mute, not to the next widget in the
	 * window. */
	{
		snprintf(live, sizeof live, "1 " IN ",up,1," BOB);
		ended_in[0] = '\0';
		bar.set_muted(false);
		bar.set_now(NOW);
		bar.refresh();
		bar.set_now(NOW + 10u);
		snprintf(live, sizeof live, "3 " IN ",up,1," BOB " " OUT ",ringing-out,1," BOB " " SECOND ",ringing-in,1," CLEO);
		CHECK(bar.refresh() && bar.shown_id() == SECOND && bar.up_id() == IN
		              && bar.said() == "cleo is calling you (audio). In a call with bob (audio), 0:10.",
		      "a second call ringing over one up did not say both");
		CHECK(bar.buttons() == QStringList({ "Decline", "Answer and end the call with bob", "Mute", "Hang up" }),
		      "a second call ringing over one up hid the one up's Mute and Hang up, or Answer did not say it ends it");
		CHECK(bar.audio()->running() && bar.audio()->id() == IN,
		      "the sound of the call up stopped while a second rang");
		bar.set_now(NOW + 11u);
		bar.tick();
		CHECK(bar.said().endsWith("In a call with bob (audio), 0:11."),
		      "the time of the call up stood still while a second rang");
		QPushButton *answer = bar.findChild<QPushButton *>("call_bar_answer");
		QPushButton *after = new QPushButton("Back Up...", &bar);
		bar.show();
		bar.activateWindow();
		app.processEvents();
		answer->setFocus(Qt::OtherFocusReason);
		app.processEvents();
		const bool focused = answer->hasFocus();
		CHECK(bar.answer() && bar.shown_id() == SECOND && bar.up_id() == SECOND
		              && bar.said() == "In a call with cleo (audio), 0:00." && bar.audio()->id() == SECOND
		              && !strcmp(live, "1 " SECOND ",up,1," CLEO),
		      "Answer over a call up did not end the one up and take the new one");
		CHECK(logged.contains("The call with bob ended to answer cleo.") && out_hung == 1,
		      "the calls ended to answer another were not ended, or not told the log");
		CHECK(focused && bar.findChild<QPushButton *>("call_bar_mute")->hasFocus() && !after->hasFocus(),
		      "Answer pressed let the focus go to the next widget, not Mute");
		delete after;
		bar.hide();
		/* AND HANG UP OVER ONE RINGING ends the one up, not the ringing. */
		CHECK(bar.hang_up() && bar.up_id().isEmpty() && !strcmp(live, "0"), "Hang up did not end the call up");
	}

	/* MUTE IS THE CALL'S IT WAS PRESSED IN (sec 2229): its sound started again is muted still, and
	 * the next call says Mute with its microphone on. */
	{
		snprintf(live, sizeof live, "1 " IN ",up,1," BOB);
		ended_in[0] = '\0';
		CHECK(bar.refresh() && !bar.audio()->muted(), "a call came up muted");
		bar.set_muted(true);
		bar.audio()->stop();
		CHECK(bar.refresh() && bar.audio()->running() && bar.audio()->muted() && bar.buttons().contains("Unmute"),
		      "a muted call's sound, started again, was heard");
		snprintf(live, sizeof live, "1 " SECOND ",up,1," CLEO);
		CHECK(bar.refresh() && bar.audio()->id() == SECOND && !bar.audio()->muted()
		              && bar.buttons() == QStringList({ "Mute", "Hang up" }),
		      "a call after a muted one said Unmute while its microphone was on");
	}

	/* WHO CALLS, AS THE PICTURE THEY CHOSE, sec 2225: beside the words, large over the whole
	 * screen, gone with the call; a group's call shows the caller while it rings. */
	{
		fzn_call_bar w(node, nullptr);
		picture_node pictures;
		QLabel *face = w.findChild<QLabel *>("call_bar_face");
		const auto shown = [&]() {
			const QImage i = face->pixmap(Qt::ReturnByValue).toImage();

			return face->isHidden() || i.isNull() ? QColor() : i.pixelColor(i.width() * 3 / 4, i.height() / 2);
		};

		pictures.add(QByteArray::fromHex(BOB), picture_bytes(QColor(0, 90, 0)));
		w.answer_binary(picture_node::answer, &pictures);
		snprintf(live, sizeof live, "1 " IN ",ringing-in,1," BOB);
		CHECK(w.refresh() && face && shown().isValid() && face->accessibleName() == "The picture of bob", "no face beside who calls");
		CHECK(picture_until([&]() { return shown() == QColor(0, 90, 0); }), "bob calls, and his picture is not shown");
		const int beside = face->pixmap(Qt::ReturnByValue).height();
		w.resize(360, 640);
		fzn_test_shot(&w, "call_bar_face");
		CHECK(fzn_test_past_phone(&w).isEmpty(), qPrintable("a call is wider than a phone with large letters: " + fzn_test_past_phone(&w)));
		{
			const fzn_test_dark dark(true);

			app.processEvents();
			fzn_test_shot(&w, "call_bar_face_dark");
		}
		app.processEvents();
		w.set_screen(true);
		CHECK(w.refresh() && w.screen() && face->pixmap(Qt::ReturnByValue).height() >= 3 * beside, "over the whole screen his picture is no larger");
		if (const char *dir = getenv("FZN_SHOT_DIR")) {
			w.resize(320, 640);
			w.show();
			app.processEvents();
			(void)w.grab().save(QString::fromUtf8(dir) + "/call_bar_face-screen.png");
		}
		snprintf(live, sizeof live, "0");
		CHECK(w.refresh() && !shown().isValid(), "a face stood in the bar with no call");
	}

	/* OF TWO, THE ONE RINGING HERE. */
	snprintf(live, sizeof live, "2 " OUT ",up,1," BOB " " IN ",ringing-in,1," BOB);
	CHECK(bar.refresh() && bar.shown_id() == IN
	              && bar.buttons() == QStringList({ "Decline", "Answer and end the call with bob", "Mute", "Hang up" }),
	      "of a call up and one ringing here, the one ringing here was not shown");

	/* A CALL RINGING HERE AS A SCREEN, sec 1247: allowed, the bar grows
	 * while it rings -- Answer tall -- and the host is told once as it
	 * starts; answered, a bar again, the host told it stopped. */
	{
		QList<bool> told;
		bar.on_ringing([&told](bool ringing) { told << ringing; });
		bar.set_screen(true);
		snprintf(live, sizeof live, "0");
		bar.refresh();
		told.clear();
		snprintf(live, sizeof live, "1 " IN ",ringing-in,1," BOB);
		ended_in[0] = '\0';
		QPushButton *answer = nullptr;
		for (QPushButton *b : bar.findChildren<QPushButton *>())
			if (b->text() == "Answer")
				answer = b;
		CHECK(bar.refresh() && bar.screen() && answer && answer->minimumHeight() >= 40 && told == QList<bool>({ true }),
		      "a call ringing here was not a screen with Answer large, or the host not told");
		/* DECLINE RED ON THE LEFT, ANSWER GREEN ON THE RIGHT (sec 1491). */
		{
			QPushButton *decline = bar.findChild<QPushButton *>("call_bar_decline");
			bar.resize(360, 640);
			bar.show();
			app.processEvents();
			CHECK(answer && decline && decline->geometry().right() < answer->geometry().left()
			              && ground_of(decline).red() > ground_of(decline).green()
			              && ground_of(answer).green() > ground_of(answer).red(),
			      "the ringing screen did not put Decline red on the left and Answer green on the right");
			/* AND THEIR WHITE WORDS READ: white on #1e8e3e was 4.2 to 1
			 * (fuzzypickles' a11y walk). */
			const QPalette before = app.palette();
			for (const bool dark : { false, true }) {
				QPalette p(dark ? QColor(45, 45, 45) : QColor(239, 239, 239), dark ? QColor(30, 30, 30) : QColor(255, 255, 255));

				p.setColor(QPalette::ButtonText, dark ? Qt::white : Qt::black);
				app.setPalette(p);
				app.processEvents();
				const double yes = fzn_contrast(ground_of(answer), Qt::white), no = fzn_contrast(ground_of(decline), Qt::white);
				CHECK(yes >= FZN_CONTRAST_LEAST && no >= FZN_CONTRAST_LEAST,
				      qPrintable(QStringLiteral("white on the ringing screen's Answer or Decline is too faint: %1 and %2, dark %3")
				                         .arg(yes)
				                         .arg(no)
				                         .arg(dark)));
			}
			app.setPalette(before);
		}
		CHECK(bar.refresh() && told.size() == 1, "the host was told again while the same call rang");
		CHECK(bar.answer() && !bar.screen() && answer->minimumHeight() == 0 && told == QList<bool>({ true, false }),
		      "answered, the bar stayed a screen, or the host was not told it stopped ringing");
	}

	/* THE OTHER END'S PICTURE IN THE BAR, sec 1262: a video call up, its
	 * channel over a socketpair standing in for the node; a picture come,
	 * shown; the call gone, gone. */
	{
		static const uint8_t ok_status[] = { 0, 3, 19, 0, 0 };
		static uint8_t wire[2 + 8192 + 64];
		fzn_call_bar seen_bar(node, nullptr, QStringLiteral("/nonexistent"));
		QImage red(320, 240, QImage::Format_RGB32);
		int sv[2];
		size_t n = 0, got = 0, len;

		/* THE CALL ANSWERED ABOVE IS UP, and a bar starts its sound as it
		 * is made: with this machine's own microphone, before sec 2100's last part. */
		CHECK(seen_bar.audio()->running() && seen_bar.audio()->is_test(),
		      "a bar made while a call was up took this machine's own microphone and speaker");
		red.fill(QColor(220, 20, 20));
		seen_bar.set_now(NOW);
		CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0
		              && write(sv[1], ok_status, sizeof(ok_status)) == (ssize_t)sizeof(ok_status)
		              && seen_bar.video()->attach(sv[0], IN),
		      "fixture: the picture's channel attached");
		/* THE CHANNEL'S ASKING, read and set aside. */
		if (read(sv[1], wire, 2) == 2 && (len = (size_t)wire[0] << 8 | wire[1]) + 2u <= sizeof(wire))
			while (got < len && read(sv[1], wire + 2, len) > 0)
				got = len;
		/* A CALL RUNG AS SOUND still shows a picture that comes (sec 1491). */
		snprintf(live, sizeof live, "1 " IN ",up,1," BOB);
		ended_in[0] = '\0';
		seen_bar.refresh();
		CHECK(!seen_bar.picture_shown(), "a picture was shown before one came");
		/* ONE SENT, ECHOED BACK AS THE OTHER END'S. */
		if (seen_bar.video()->send_picture(red) && read(sv[1], wire, 2) == 2) {
			len = (size_t)wire[0] << 8 | wire[1];
			got = 0;
			while (got < len) {
				const ssize_t r = read(sv[1], wire + 2 + got, len - got);
				if (r <= 0)
					break;
				got += (size_t)r;
			}
			n = got == len && write(sv[1], wire, len + 2u) == (ssize_t)(len + 2u) ? len : 0u;
		}
		seen_bar.video()->poll();
		CHECK(n && seen_bar.picture_shown(), "the other end's picture was not shown in the bar, on a call rung as sound");
		/* STOPPED ARRIVING, BLANKED after 1.5 s, not left standing. */
		{
			QElapsedTimer waited;
			waited.start();
			while (waited.elapsed() < FZN_CALL_BAR_STILL_MS + 200)
				app.processEvents(QEventLoop::AllEvents, 50);
			seen_bar.tick();
			CHECK(!seen_bar.picture_shown(), "a picture that stopped arriving was left standing");
		}
		/* THE NODE CLOSED THE CHANNEL: not opened again for this call. */
		close(sv[1]);
		seen_bar.video()->poll();
		seen_bar.refresh();
		CHECK(seen_bar.video()->closed_id() == IN && !seen_bar.video()->running()
		              && seen_bar.video()->trouble() == "The call's picture stopped.",
		      "a channel the node closed was opened again for the same call");
		snprintf(live, sizeof live, "0");
		snprintf(ended_in, sizeof ended_in, "hung-up");
		seen_bar.refresh();
		CHECK(!seen_bar.picture_shown(), "the picture stayed once the call was gone");
	}

	/* ANSWER OVER A CALL UP AT A PHONE'S WIDTH, sec 2101: 1080 dots at
	 * 420 dpi is 411 wide, and "Answer and end the call with bob" was cut
	 * at both ends of its button on the ringing screen, Decline squeezed.
	 * There, what it ends is said above the buttons and the button says
	 * Answer, every button as wide as its words; at a desktop's width the
	 * button says it all again. */
	{
		fzn_call_bar narrow(node, nullptr);

		narrow.audio()->set_test_io([](int16_t *, size_t) { return (size_t)0; }, [](const int16_t *, size_t) {});
		narrow.set_screen(true);
		snprintf(live, sizeof live, "2 " IN ",up,1," BOB " " SECOND ",ringing-in,1," CLEO);
		ended_in[0] = ended_second[0] = '\0';
		narrow.resize(411, 760);
		narrow.show();
		QCoreApplication::processEvents();
		CHECK(narrow.refresh() && narrow.screen(), "fixture: cleo ringing as a screen over the call with bob");
		QCoreApplication::processEvents();
		{
			QStringList cut;
			for (QPushButton *b : narrow.findChildren<QPushButton *>())
				if (b->isVisible() && b->width() < b->sizeHint().width())
					cut << QStringLiteral("%1 (%2 of %3)").arg(b->text()).arg(b->width()).arg(b->sizeHint().width());
			const QLabel *ending = narrow.findChild<QLabel *>("call_bar_ending");
			/* A PHONE'S WINDOW DOES NOT GROW: the bar has to fit in it. */
			if (narrow.minimumSizeHint().width() > 411)
				cut << QStringLiteral("the bar wants %1 of 411").arg(narrow.minimumSizeHint().width());
			CHECK(cut.isEmpty() && narrow.buttons().contains("Answer") && ending && ending->isVisible()
			              && ending->text() == "Answering ends the call with bob.",
			      qPrintable("at a phone's width a button was cut, or what Answer ends not said above it: "
			                 + cut.join(", ")));
		}
		narrow.resize(900, 400);
		QCoreApplication::processEvents();
		CHECK(narrow.buttons().contains("Answer and end the call with bob")
		              && !narrow.findChild<QLabel *>("call_bar_ending")->isVisible(),
		      "at a desktop's width Answer did not say what it ends on its button");
		narrow.hide();
		snprintf(live, sizeof live, "0");
		narrow.refresh();
	}

	/* A MICROPHONE ALLOWED DURING THE CALL, sec 2100: refused, the bar says
	 * so; allowed in the phone's settings, it is opened and the refusal
	 * gone at the bar's next second, and at its next refresh -- coming back
	 * to the window may bring either first. */
	{
		fzn_call_bar shy(node, nullptr);
		bool allowed = false;

		shy.audio()->set_test_io([](int16_t *, size_t) { return (size_t)0; }, [](const int16_t *, size_t) {});
		shy.audio()->set_test_permission([&allowed]() { return allowed; });
		snprintf(live, sizeof live, "1 " IN ",up,1," BOB);
		ended_in[0] = '\0';
		CHECK(shy.refresh() && shy.said().contains("microphone"), "a microphone refused was not said on the bar");
		allowed = true;
		shy.tick();
		CHECK(!shy.said().contains("microphone") && shy.audio()->trouble().isEmpty(),
		      "a microphone allowed during the call was still refused at the bar's next second");
		shy.audio()->stop();
		allowed = false;
		CHECK(shy.refresh() && shy.said().contains("microphone"), "fixture: the microphone refused again");
		allowed = true;
		CHECK(shy.refresh() && !shy.said().contains("microphone") && shy.audio()->trouble().isEmpty(),
		      "a microphone allowed during the call was still refused at the bar's next refresh");
		snprintf(live, sizeof live, "0");
		shy.refresh();
	}

	/* THE SPEAKER, sec 2100: offered on a call up where the device has the
	 * choice, a call of sound starting on the earpiece and a video call on
	 * the loudspeaker; pressed, said to the device and the button saying
	 * what it will do next. Not offered where there is no choice -- every
	 * check above. */
	{
		fzn_call_bar loud(node, nullptr);
		QList<bool> routed;

		bool two_ways = false;
		QStringList told;

		loud.audio()->set_test_io([](int16_t *, size_t) { return (size_t)0; }, [](const int16_t *, size_t) {});
		loud.audio()->set_test_route([&routed](bool on) {
			routed << on;
			return true;
		});
		loud.on_log([&told](const QString &line) { told << line; });
		/* A LOUDSPEAKER ALONE, sec 2112 -- a tablet, an emulator: no
		 * Speaker, nothing chosen, and the log told why. */
		loud.audio()->set_test_speaker_ways([&two_ways]() { return two_ways; });
		snprintf(live, sizeof live, "1 " IN ",up,1," BOB);
		ended_in[0] = '\0';
		CHECK(loud.refresh() && loud.buttons() == QStringList({ "Mute", "Hang up" }) && routed.isEmpty()
		              && told.filter("loudspeaker alone").size() == 1,
		      "a phone with a loudspeaker alone offered Speaker, chose a way, or did not log why");
		two_ways = true;
		CHECK(loud.refresh() && loud.buttons() == QStringList({ "Mute", "Speaker", "Hang up" }) && routed == QList<bool>({ false })
		              && !loud.audio()->speaker(),
		      "a call of sound up did not offer the speaker, or did not start on the earpiece");
		loud.findChild<QPushButton *>("call_bar_speaker")->click();
		CHECK(routed == QList<bool>({ false, true }) && loud.audio()->speaker()
		              && loud.buttons() == QStringList({ "Mute", "Speaker off", "Hang up" }),
		      "Speaker pressed did not put the call on the loudspeaker, or its button did not offer Speaker off");
		CHECK(loud.refresh() && routed.size() == 2, "the speaker was chosen again for the same call at a refresh");
		loud.findChild<QPushButton *>("call_bar_speaker")->click();
		snprintf(live, sizeof live, "1 " SECOND ",up,3," CLEO);
		CHECK(loud.refresh() && routed == QList<bool>({ false, true, false, true }) && loud.buttons().contains("Speaker off")
		              && loud.audio()->id() == SECOND,
		      "a video call did not start on the loudspeaker");
		snprintf(live, sizeof live, "0");
		loud.refresh();
	}

	/* THE WORDS ABOVE THE BUTTONS AT A PHONE'S WIDTH, sec 2111: a video
	 * call up with a long name and a notice, four buttons -- Mute,
	 * Speaker, Camera, Hang up -- at 411 wide; beside them the words had
	 * 60 pixels, seven lines cut (fuzzypickles, Android 16). There they
	 * take the width above the buttons, whole; at a desktop's width they
	 * are beside the buttons again. */
	{
		fzn_call_bar thin(node, nullptr, QStringLiteral("/nonexistent"));

		thin.audio()->set_test_io([](int16_t *, size_t) { return (size_t)0; }, [](const int16_t *, size_t) {});
		thin.audio()->set_test_route([](bool) { return true; });
		thin.audio()->set_test_permission([]() { return false; });
		thin.set_now(NOW);
		snprintf(live, sizeof live, "1 " IN ",up,3," BART);
		ended_in[0] = '\0';
		thin.resize(411, 400);
		thin.show();
		QCoreApplication::processEvents();
		CHECK(thin.refresh() && thin.buttons().size() == 4 && thin.said().contains("Bartholomew")
		              && thin.said().contains("microphone"),
		      "fixture: a video call up with a long name, a notice and four buttons");
		QCoreApplication::processEvents();
		{
			const QLabel *words = thin.findChild<QLabel *>("call_bar_text");
			/* IN THE BAR, whatever line they stand in within it. */
			const auto at = [&]() { return QRect(words->mapTo(&thin, QPoint(0, 0)), words->size()); };
			QStringList wrong;
			for (QPushButton *b : thin.findChildren<QPushButton *>())
				if (b->isVisible() && words && at().bottom() >= b->geometry().top())
					wrong << QStringLiteral("not above %1").arg(b->text());
			if (words && words->width() < 300)
				wrong << QStringLiteral("%1 wide").arg(words->width());
			if (words && words->height() < words->heightForWidth(words->width()))
				wrong << QStringLiteral("cut, %1 of %2 high").arg(words->height()).arg(words->heightForWidth(words->width()));
			if (thin.minimumSizeHint().width() > 411)
				wrong << QStringLiteral("the bar wants %1 of 411").arg(thin.minimumSizeHint().width());
			CHECK(words && wrong.isEmpty(), qPrintable("at a phone's width the bar's words were not a line of their "
			                                           "own above the buttons, whole: "
			                                           + wrong.join(", ")));
			thin.resize(900, 200);
			QCoreApplication::processEvents();
			const QPushButton *hang = thin.findChild<QPushButton *>("call_bar_hangup");
			CHECK(words && hang && at().right() < hang->geometry().left()
			              && at().bottom() >= hang->geometry().top(),
			      "at a desktop's width the bar's words were not beside the buttons again");
		}
		thin.hide();
		snprintf(live, sizeof live, "0");
		thin.set_now(NOW + 100u);
		thin.refresh();
	}

	/* THE CAMERA OF THE CALL BEFORE, sec 2113: on in a video call with bob,
	 * an audio call from cleo answered over it -- bob's ended -- and the
	 * camera was on in cleo's unasked, "Stop camera" (fuzzypickles,
	 * Android 16). It starts off there; a video call after it starts with
	 * it on, as each does. No channel opens (no node at the socket), so no
	 * camera is opened either. */
	{
		fzn_call_bar seen(node, nullptr, QStringLiteral("/nonexistent"));

		seen.audio()->set_test_io([](int16_t *, size_t) { return (size_t)0; }, [](const int16_t *, size_t) {});
		seen.set_now(NOW);
		second_up = 0;
		snprintf(live, sizeof live, "1 " IN ",up,3," BOB);
		ended_in[0] = ended_second[0] = '\0';
		CHECK(seen.refresh() && seen.buttons().contains("Stop camera"), "fixture: a video call up, its camera on");
		snprintf(live, sizeof live, "2 " IN ",up,3," BOB " " SECOND ",ringing-in,1," CLEO);
		seen.refresh();
		CHECK(seen.answer() && seen.up_id() == SECOND && seen.buttons().contains("Camera")
		              && !seen.buttons().contains("Stop camera") && !seen.own_picture_shown(),
		      "the camera of the call before was on in an audio call answered over it");
		snprintf(live, sizeof live, "0");
		snprintf(ended_second, sizeof ended_second, "ended");
		seen.refresh();
		snprintf(live, sizeof live, "1 " OUT ",up,3," BOB);
		ended_out[0] = '\0';
		CHECK(seen.refresh() && seen.buttons().contains("Stop camera"), "a video call after it did not start with the camera on");
		snprintf(live, sizeof live, "0");
		seen.set_now(NOW + 100u);
		seen.refresh();
	}

	/* THE CALL OVER, HEARD BY ITS SOUND FIRST, sec 2109: the node refuses
	 * its frames "the call ended" before the bar has refreshed, and the
	 * bar is told, says the ending and carries nothing. */
	{
		fzn_call_bar ender(node, nullptr);

		ender.audio()->set_test_io([](int16_t *pcm, size_t cap) {
			size_t i;
			for (i = 0; i < 160u && i < cap; i++)
				pcm[i] = 0;
			return i;
		}, [](const int16_t *, size_t) {});
		ender.set_now(NOW);
		snprintf(live, sizeof live, "1 " IN ",up,1," BOB);
		ended_in[0] = '\0';
		CHECK(ender.refresh() && ender.audio()->running(), "fixture: a call up, its sound carried");
		snprintf(live, sizeof live, "0");
		snprintf(ended_in, sizeof ended_in, "hung-up");
		frames_over = 1;
		ender.set_now(NOW + 5u);
		ender.audio()->tick(1000);
		QCoreApplication::processEvents();
		CHECK(!ender.audio()->running() && ender.said() == "Call with bob ended, 0:05.",
		      "a call over, heard by its sound, was not said ended on the bar");
		frames_over = 0;
		ender.set_now(NOW + 5u + FZN_CALL_BAR_ENDED_S);
		ender.refresh();
	}

	/* WHO IS IN A CALL OF SEVERAL, sec 2350: ten of cabin, this user the fourth, as the node says
	 * them; each as a tile with how they are, and who is rung or out in a line under them. */
	{
		several s;
		const auto person = [](int i, int how, int lost, bool mine) {
			return QStringLiteral("%1,%2,%3,%4,%5").arg(i).arg(how).arg(lost).arg(mine ? 1 : 0).arg(several_key(i));
		};
		s.up = false;
		/* OVER A PAGE, as a host has it; made first, so that the bar is gone before it. */
		QWidget page;
		fzn_call_bar w(several_node, &s);
		s.up = true;
		auto *col = new QVBoxLayout(&page);

		col->setContentsMargins(0, 0, 0, 0);
		col->addWidget(&w);
		col->addStretch(1);
		fzn_call_people *who = w.people();
		QStringList log;

		w.audio()->set_test_io([](int16_t *, size_t) { return (size_t)0; }, [](const int16_t *, size_t) {});
		w.on_log([&log](const QString &line) { log << line; });
		w.set_now(NOW);
		s.people = QStringList({ person(0, 2, 0, false), person(1, 2, 34, false), person(2, 2, 255, false), person(3, 2, 0, true),
		                         person(4, 2, 2, false), person(5, 2, 0, false), person(6, 2, 0, false), person(7, 1, 255, false),
		                         person(8, 4, 255, false), person(9, 1, 255, false) });
		s.muted = 2;
		page.resize(900, 680);
		page.show();
		CHECK(w.refresh(), "fixture: a call of ten in cabin");
		w.audio()->tick(1000);
		w.tick();
		CHECK(!who->isHidden() && who->said()
		              == QStringList({ "ada", "bo: bad connection", "cy: muted", "eve", "fay", "gus", "You", "Ringing: hal, jo. Not in the call: ida." }),
		      qPrintable("who is in a call of several, and how, was not said: " + who->said().join(" | ")));
		CHECK(w.buttons().contains("Leave") && !w.buttons().contains("Hang up") && !w.buttons().contains("End for everyone")
		              && !w.buttons().contains("Bring in..."),
		      "one of several was not offered to leave, or what is only for who rang it");
		several_shot(&page, 900, 680, "group_member");
		several_shot(&page, 640, 360, "group_member");
		several_shot(&page, 320, 640, "group_member");
		{
			const fzn_test_touch finger;

			several_shot(&page, 320, 640, "group_member_finger");
			several_shot(&page, 640, 360, "group_member_finger");
			CHECK(w.minimumSizeHint().width() <= 320, "a call of several asks more width than a cover screen has");
		}
		/* ANOTHER'S DEVICE CARRIES IT ON, sec 2390: said once, for a few seconds; who is out of it can
		 * be rung again by anybody in it, and a contact who was not rung cannot. */
		log.clear();
		s.carrier = QStringLiteral("0,1,1,1,2,%1,1").arg(several_key(0));
		w.tick();
		w.tick();
		CHECK(w.said().endsWith(" ada's device went off: the call goes on.") && log.filter("went off").size() == 1,
		      qPrintable("that a call goes on through another device was not said once: " + w.said() + " | " + log.join(" | ")));
		several_shot(&page, 900, 680, "group_moved");
		several_shot(&page, 320, 640, "group_moved");
		CHECK(w.buttons().contains("Bring in...") && !w.buttons().contains("End for everyone"),
		      "a member was not offered to ring somebody again, or was offered to end the call for all");
		{
			QStringList again;

			fzn_menu_set_exec([&again](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
				for (QAction *a : menu->actions())
					again << a->text();
				return nullptr;
			});
			w.findChild<QPushButton *>("call_bar_bring")->click();
			fzn_menu_set_exec({});
			CHECK(again == QStringList({ "Ring again:", "ida" }), qPrintable("a member was offered whom they cannot ring: " + again.join(", ")));
		}
		w.set_now(NOW + 7u);
		s.carrier = QStringLiteral("0,1,1,1,9,%1,1").arg(several_key(0));
		w.tick();
		CHECK(!w.said().contains("went off"), "that the call went on elsewhere stood on");
		/* HANDED OVER by who left, or taken from this very device: nothing is said. */
		s.carrier = QStringLiteral("0,1,2,2,0,%1,1").arg(several_key(0));
		w.tick();
		s.carrier = QStringLiteral("0,1,3,1,0,%1,0").arg(several_key(3));
		w.tick();
		CHECK(!w.said().contains("went off") && !w.buttons().contains("Bring in..."),
		      qPrintable("a call handed over was said as a device gone off, or bringing in offered where it cannot be: " + w.said()));
		s.carrier.clear();
		w.set_now(NOW);
		/* A MEMBER LEAVES by hanging up as ever, and is not offered it again in the bar: they know of it. */
		s.told.clear();
		s.going = QStringLiteral(IN ",3,%1," CABIN ",240,6,0").arg(several_key(0));
		CHECK(w.hang_up() && s.told == QStringList({ IN " leave" }) && w.said() == "You left the call in cabin after 0:00." && !w.buttons().contains("Join"),
		      qPrintable("leaving was not said as leaving, or the call offered at once: " + w.said()));
		w.set_now(NOW + 60u);
		CHECK(w.refresh() && w.isHidden(), "the bar stood for a call the person left");

		/* WHOEVER RANG IT: brings in, ends it for all, and leaves it to the others. */
		s.up = true;
		s.going.clear();
		s.muted = -1;
		s.people = QStringList({ person(0, 2, 0, true), person(1, 2, 0, false), person(2, 5, 255, false), person(3, 6, 255, false),
		                         person(4, 2, 0, false) });
		CHECK(w.refresh() && w.buttons().contains("Leave") && w.buttons().contains("End for everyone") && w.buttons().contains("Bring in...")
		              && who->said() == QStringList({ "bo", "eve", "You", "Not in the call: cy (declined), dan (did not answer)." }),
		      qPrintable("whoever rang a call of several was not offered what they can do: " + w.buttons().join(", ") + " | " + who->said().join(" | ")));
		{
			const fzn_test_touch finger;

			several_shot(&page, 900, 680, "group_caller_finger");
			several_shot(&page, 640, 360, "group_caller_finger");
			several_shot(&page, 320, 640, "group_caller_finger");
			CHECK(w.minimumSizeHint().width() <= 320, "the caller's buttons ask more width than a cover screen has");
		}
		/* ONE ASK MISSED, and who is in it stands: Leave stays Leave. */
		s.misses = true;
		w.tick();
		CHECK(w.refresh() && w.buttons().contains("Leave") && !w.buttons().contains("Hang up") && who->said().contains("bo"),
		      qPrintable("an ask the node missed made the call of several one of two: " + w.buttons().join(", ")));
		s.misses = false;
		/* SOMEBODY WHO IS NO CONTACT: that is not asked at each picture of them. */
		const auto names_in_twenty = [&]() {
			s.names = 0;
			for (int i = 0; i < 20; i++)
				(void)w.refresh();
			return s.names;
		};
		const int known = names_in_twenty();
		s.people << QStringLiteral("11,2,0,0,%1").arg(several_key(20));
		CHECK(w.refresh(), "fixture: a stranger in it");
		const int with_one = names_in_twenty();
		CHECK(with_one < known + 3, qPrintable(QString("the contacts were asked for %1 times in 20, and %2 with a stranger in it").arg(known).arg(with_one)));
		s.people.removeLast();
		(void)w.refresh();
		QStringList offered;
		fzn_menu_set_exec([&offered](QMenu *menu, QWidget *, const QPoint &) {
			QAction *pick = nullptr;

			for (QAction *a : menu->actions()) {
				offered << a->text();
				if (a->text() == "cy")
					pick = a;
			}
			return pick;
		});
		s.told.clear();
		w.findChild<QPushButton *>("call_bar_bring")->click();
		CHECK(offered == QStringList({ "Ring again:", "cy", "dan", "Bring in a contact:", "fay", "gus", "hal", "ida", "jo" })
		              && s.told == QStringList({ QString(IN " ring ") + several_key(2) }),
		      qPrintable("bringing in did not offer who is out and the other contacts, or rang nobody: " + offered.join(", ")));
		s.refuses = true;
		w.findChild<QPushButton *>("call_bar_bring")->click();
		CHECK(w.said().startsWith("Could not ring cy: they are in the call."), "somebody not rung was not said");
		s.refuses = false;
		fzn_menu_set_exec({});
		w.set_now(NOW + 70u);

		/* BACK IN THEIR OWN CALL, which another carries now: not theirs to end for all. */
		s.carrier = QStringLiteral("0,1,1,1,30,%1,1").arg(several_key(0));
		CHECK(w.refresh() && !w.buttons().contains("End for everyone") && w.buttons().contains("Leave"),
		      "a call another carries was offered to be ended for all");
		{
			QStringList again;

			fzn_menu_set_exec([&again](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
				for (QAction *a : menu->actions())
					again << a->text();
				return nullptr;
			});
			w.findChild<QPushButton *>("call_bar_bring")->click();
			fzn_menu_set_exec({});
			CHECK(again == QStringList({ "Ring again:", "cy", "dan" }),
			      qPrintable("contacts were offered whom the device that carries the call does not ring: " + again.join(", ")));
		}
		s.carrier.clear();

		/* ANOTHER RINGS: Answer leaves the one of several, and ends nobody's call. */
		s.others = QStringLiteral(SECOND ",ringing-in,1,%1").arg(several_key(5));
		s.told.clear();
		page.resize(900, 680);
		QCoreApplication::processEvents();
		CHECK(w.refresh() && w.buttons().contains("Answer and leave the call in cabin"), "Answer did not say that it leaves the call of several");
		CHECK(w.answer() && s.told == QStringList({ SECOND " answer", IN " leave" }), qPrintable("answering did not leave the call of several: " + s.told.join(", ")));
		s.others.clear();

		/* A LEAVING NOT ANSWERED may have been done: no hang-up after it, which would end it for all. */
		{
			fzn_gui_rpc c;

			fzn_gui_rpc_init(&c, several_node, &s);
			s.leaves_unsaid = true;
			s.told.clear();
			CHECK(!fzn_call_let_go(&c.c, IN) && s.told == QStringList({ IN " leave", IN " leave" }),
			      qPrintable("a leaving not answered was followed by: " + s.told.join(", ")));
			s.leaves_unsaid = false;
		}

		/* LEFT BY WHOEVER CARRIES IT: it goes on through here, said so, and is theirs to end or join. */
		s.going = QStringLiteral(IN ",3,-," CABIN ",300,2,1");
		(void)w.refresh();
		w.set_now(NOW + 80u);
		CHECK(w.refresh() && !w.isHidden() && w.said() == "The call in cabin goes on through this device: 2 in it, 5:00."
		              && w.buttons() == QStringList({ "End for everyone", "Join" }),
		      qPrintable("a call this device carries for others was not said, or not to be ended: " + w.said() + " | " + w.buttons().join(", ")));
		several_shot(&page, 320, 640, "group_goes_on");
		s.told.clear();
		CHECK(w.join() && s.told == QStringList({ IN " answer" }) && w.up_id() == IN && who->said().contains("bo"), "the call that goes on was not joined again");
		/* THE CALL OF ANOTHER, which this device carries on: to come back to, and not to end. */
		s.up = false;
		s.going = QStringLiteral(IN ",3,%1," CABIN ",300,2,1").arg(several_key(0));
		w.set_now(NOW + 100u);
		CHECK(w.refresh() && w.buttons() == QStringList({ "Join" }), qPrintable("another's call was offered to be ended: " + w.buttons().join(", ")));
		s.going = QStringLiteral(IN ",3,%1," CABIN ",300,2,1").arg(several_key(9));
		CHECK(w.refresh() && w.buttons().contains("End for everyone"), "this user's own call, named, was not theirs to end");
		s.up = true;
		s.going.clear();
		CHECK(w.refresh(), "fixture: in the call again, and carrying it");
		/* ENDED FOR ALL by two presses, not one. */
		s.told.clear();
		w.findChild<QPushButton *>("call_bar_end")->click();
		CHECK(s.told.isEmpty() && w.buttons().contains("Press again to end it"), "one press ended the call for everybody");
		w.findChild<QPushButton *>("call_bar_end")->click();
		CHECK(s.told == QStringList({ IN " hangup" }) && w.up_id().isEmpty(), "End for everyone did not end the call");

		/* DROPPED OUT: offered with Join, and not once it was put aside; nor one turned down. */
		s.up = true;
		s.going.clear();
		s.ended = QStringLiteral("gone");
		CHECK(w.refresh(), "fixture: in the call again");
		s.up = false;
		s.going = QStringLiteral(IN ",3,%1," CABIN ",320,2,0").arg(several_key(1));
		CHECK(w.refresh() && w.said() == "Call in cabin lost after 0:00: the other end went away. A call in cabin is under way: 2 in it, 5:20."
		              && w.buttons() == QStringList({ "Not now", "Join" }),
		      qPrintable("a call dropped out of was not offered again: " + w.said()));
		s.refuses = true;
		CHECK(!w.join() && w.said().startsWith("Could not join the call: they are in the call."), "a call not joined was not said");
		s.refuses = false;
		w.not_now();
		CHECK(w.isHidden(), "a call put aside was offered on");
		/* A CALL OF TWO as ever. */
		s.going.clear();
		s.others = QStringLiteral(SECOND ",up,1,%1").arg(several_key(5));
		CHECK(w.refresh() && who->isHidden() && w.buttons() == QStringList({ "Mute", "Hang up" }), "a call of two was shown as one of several");
		s.others.clear();
		(void)w.refresh();
	}

	/* THE TILES: as large as the height allows, a part of them where it is little, whoever speaks
	 * among it; and the cameras of ten with their names. */
	{
		static const char *const NAMES[] = { "ada", "Bartholomew Featherstonehaugh", "cy", "dan", "eve", "fay", "gus", "hal", "ida", "You" };
		QVector<fzn_call_person> ten;
		QWidget page;
		auto *col = new QVBoxLayout(&page);
		auto *who = new fzn_call_people([](const fzn_call_person &p, int px) { return fzn_face_draw(QImage(), p.name, p.key, px, 1.0); }, &page);

		col->addWidget(who);
		col->addStretch(1);
		for (int i = 0; i < 10; i++) {
			fzn_call_person p;

			p.from = (uint16_t)i;
			p.how = FZN_RPC_HOW_IN;
			p.key = QByteArray::fromHex(several_key(i).toLatin1());
			p.name = NAMES[i];
			ten << p;
		}
		ten[8].speaking = true;
		ten[1].lost = 20;
		page.resize(320, 640);
		page.show();
		QCoreApplication::processEvents();
		fzn_test_heard().clear();
		who->show_people(ten, 3 * who->fontMetrics().height());
		/* WHO LEAVES AND WHO COMES, heard; not who was in it as this user came. */
		ten[2].how = FZN_RPC_HOW_LEFT;
		who->show_people(ten, 3 * who->fontMetrics().height());
		ten[2].how = FZN_RPC_HOW_IN;
		who->show_people(ten, 3 * who->fontMetrics().height());
		who->show_people(ten, 3 * who->fontMetrics().height());
		CHECK(fzn_test_heard() == QStringList({ "cy: left.", "cy is in the call." }),
		      qPrintable("one who left a call and came back was heard as " + fzn_test_heard().join(" | ")));
		/* IN IT FROM ONE DEVICE, and no more from another: in it, and nothing to say at each look. */
		ten << ten[2];
		ten.last().how = FZN_RPC_HOW_LEFT;
		fzn_test_heard().clear();
		who->show_people(ten, 3 * who->fontMetrics().height());
		who->show_people(ten, 3 * who->fontMetrics().height());
		CHECK(fzn_test_heard().isEmpty(), qPrintable("one with two devices was heard as " + fzn_test_heard().join(" | ")));
		ten.removeLast();
		who->show_people(ten, 3 * who->fontMetrics().height());
		CHECK(who->said().contains("ida: speaking") && who->said().last() == QStringLiteral("And %1 more in the call.").arg(10 - who->columns()),
		      qPrintable("where a row fits, whoever speaks was not in it, or the rest not counted: " + who->said().join(" | ")));
		for (int i = 0; i < 10; i++)
			if (i != 4)
				ten[i].picture = several_camera(i);
		const auto seen = [&](int across, int down) {
			page.resize(across, down);
			QCoreApplication::processEvents();
			who->show_people(ten, down * 2 / 5);
			several_shot(&page, across, down, "group_cameras");
			CHECK(who->pictures() == 9 && who->said().size() == 10 && who->height() <= down / 2 && page.minimumSizeHint().width() <= across,
			      qPrintable(QStringLiteral("nine cameras at %1 by %2: %3 shown, %4 high, %5 at the least wide").arg(across).arg(down).arg(who->pictures()).arg(who->height()).arg(page.minimumSizeHint().width())));
		};
		seen(900, 680);
		seen(320, 640);
		for (int i = 2; i < 10; i++)
			ten[i].picture = QImage();
		page.resize(320, 640);
		QCoreApplication::processEvents();
		who->show_people(ten, 256);
		several_shot(&page, 320, 640, "group_two_cameras");
		CHECK(who->pictures() == 2, "two cameras among ten were not shown");
		page.resize(640, 360);
		QCoreApplication::processEvents();
		who->show_people(ten, 144);
		several_shot(&page, 640, 360, "group_two_cameras");
		CHECK(who->height() <= 180, "two cameras took more than half a phone on its side");
		who->show_people(QVector<fzn_call_person>(), 144);
		CHECK(who->isHidden(), "with nobody in a call its people stood");
	}

	/* OVER A CONVERSATION, the call of it that goes on: the group's over the group's, and not over
	 * the one with whoever rang it. */
	{
		several s;
		fzn_call_going over(several_node, &s, nullptr);
		int joined = 0;

		s.up = false;
		s.going = QStringLiteral(IN ",3,%1," CABIN ",200,3,0").arg(several_key(0));
		over.joined = [&joined] { joined++; };
		over.look(QByteArray::fromHex(several_key(0).toLatin1()), false);
		CHECK(over.isHidden(), "a group's call was said over the conversation with whoever rang it");
		over.look(QByteArray::fromHex(CABIN), true);
		CHECK(over.said() == "A call is under way: 3 in it, 3:20.", qPrintable("a group's call under way was not said over its conversation: " + over.said()));
		s.others = QStringLiteral(SECOND ",up,1,%1").arg(several_key(5));
		over.button()->click();
		CHECK(s.told == QStringList({ IN " answer", SECOND " leave" }) && joined == 1 && over.isHidden(),
		      qPrintable("Join did not join the call and let the other go: " + s.told.join(", ")));
	}

	CHECK(0, "deliberate");
	failures--;
	if (failures) {
		fprintf(stderr, "gui call_bar_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui call_bar_test: all %d checks passed\n", checks);
	return 0;
}
