/*
 * location_view_test -- positions shared with this user on a widget, sec
 * 1109, against a scripted node behind the ask callback: this host's
 * sampling and own fix, each contact's newest fix with its accuracy, age and
 * the distance and direction from here, a coarse fix said so, asking a
 * contact where they are, granting and taking back this user's own, and a
 * node that does not answer.
 */

#include "../phone_layout.h"

#include <QLabel>
#include "../location_view.h"
#include "shot.h"
#include "font_scale.h"
#include "../plain_label.h"
#include "../compass_rose.h"
#include "../menu_exec.h"

#include <QApplication>
#include <QElapsedTimer>
#include <QCheckBox>
#include <QComboBox>
#include <QHash>
#include <QHeaderView>
#include <QLineEdit>
#include <QMenu>
#include <QMouseEvent>
#include <QPointer>
#include <QPushButton>
#include <QScrollArea>
#include <QScrollBar>
#include <QTableWidget>
#include <QThread>
#include <QTimer>
#include <QVBoxLayout>
#include <atomic>

#include <new>
#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                       \
	do {                                                                                    \
		checks++;                                                                       \
		if (!(cond)) {                                                                  \
			failures++;                                                             \
			fprintf(stderr, "  FAIL location_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                               \
	} while (0)

#define ME "aaaa000000000000000000000000000000000000000000000000000000000001"
#define ROOT "bbbb000000000000000000000000000000000000000000000000000000000002"
#define NOW 1700003600u

static int silent, no_self, never_fixed;
/* THE PHONE'S POSITION REFUSED: no fix handed over, the link down. */
static int platform_off;
static int dan_shares;
/* A DEVICE THAT MAY NOT WRITE THE ESTATE'S SETTINGS, sec 2028: a share held
 * here alone, `ok host`. */
static int host_only;
/* THE CONTACTS UNREADABLE, so dan, who shares nothing, has no row (sec 2025). */
static int contacts_away;
static char last[160];
/* THE RETENTION RULES, sec 1610: this host's, in the node's spelling, the
 * estate's one, and whether an add is refused. */
static QStringList host_rules;
static QString estate_rule;
static int refuse_rules;

static size_t rules_listed(const QStringList &rules, char *reply, size_t cap)
{
	QByteArray out = QByteArray("ok ") + QByteArray::number(rules.size());

	for (const QString &r : rules)
		out += ' ' + r.toUtf8().replace(' ', "%20");
	return (size_t)snprintf(reply, cap, "%s\n", out.constData());
}

/* THE LOCATION SETTINGS (sec 1705): each key's value, and the last write. */
static QHash<QString, QString> loc_cells;
static QString loc_said;

/* ONE'S OWN DEVICES, sec 2190: this one, a phone that keeps its position and its app that does,
 * later, a tablet that does not, a laptop that does and has given none -- or one, the phone placed
 * nowhere -- and a server that says nothing. A phone marked lost, how the one asked rings, and what was last told a device. */
#define PHONE "dd01000000000000000000000000000000000000000000000000000000000001"
#define PHONE_APP "dd02000000000000000000000000000000000000000000000000000000000002"
#define TABLET "dd03000000000000000000000000000000000000000000000000000000000003"
#define LAPTOP "dd04000000000000000000000000000000000000000000000000000000000004"
#define SERVER "dd05000000000000000000000000000000000000000000000000000000000005"
#define PHONE_M "1111111111111111"
#define TABLET_M "2222222222222222"
#define LAPTOP_M "3333333333333333"
#define SERVER_M "4444444444444444"
/* THE LAPTOP CALLING ITSELF THE PHONE'S MACHINE, whose own programs do not say that of it (sec
 * 2194); and a node that takes its time, with how often it was asked meanwhile. */
static int laptop_claims;
static std::atomic<int> slow_ms, slow_asks, slow_in_window;
static int devices_on, phone_away, phone_lost, phone_placed = 1, keep_refused, own_asks, own_ask_refused;
static const char *ring_state = "asking,0,-,-,-,0";
static char told_device[200];

static size_t devices(const char *line, char *reply, size_t cap)
{
	static const struct {
		const char *key, *name, *keeps;
	} each[] = { { PHONE, "phone", "on" },
		     { PHONE_APP, "", "" },
		     { TABLET, "tablet", "off" },
		     { LAPTOP, "laptop", "on" },
		     { SERVER, "", "" } };

	if (!devices_on)
		return (size_t)snprintf(reply, cap, !strncmp(line, "list ", 5) ? "ok 0 0\n" : "ok absent\n");
	if (!strcmp(line, "list sibling 0") && phone_away)
		return (size_t)snprintf(reply, cap, "ok 2 0 " TABLET ",-,paired,9,tablet " LAPTOP ",-,paired,9,laptop\n");
	if (!strcmp(line, "list machine") && phone_away)
		return (size_t)snprintf(reply, cap, "ok 3 0000000000000000," ME " " TABLET_M "," TABLET " " LAPTOP_M "," LAPTOP "\n");
	if (!strcmp(line, "list sibling 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 5 0 " PHONE ",-,paired,9,phone " PHONE_APP ",-,paired,9,- " TABLET ",-,paired,9,tablet " LAPTOP
		                        ",-,paired,9,laptop " SERVER ",-,paired,9,-\n");
	if (!strcmp(line, "get setting host=" PHONE " host/beside"))
		return (size_t)snprintf(reply, cap, "ok host dd02000000000000\n");
	if (!strcmp(line, "get setting host=" PHONE_APP " host/beside"))
		return (size_t)snprintf(reply, cap, "ok host dd01000000000000\n");
	if (!strcmp(line, "get setting host=" LAPTOP " host/beside"))
		return (size_t)snprintf(reply, cap, laptop_claims ? "ok host dd01000000000000 dd02000000000000\n" : "ok absent\n");
	if (!strcmp(line, "list machine") && laptop_claims)
		return (size_t)snprintf(reply, cap,
		                        "ok 6 0000000000000000," ME " " PHONE_M "," PHONE " " PHONE_M "," PHONE_APP " " TABLET_M "," TABLET
		                        " " PHONE_M "," LAPTOP " " SERVER_M "," SERVER "\n");
	if (!strcmp(line, "list machine"))
		return (size_t)snprintf(reply, cap,
		                        "ok 6 0000000000000000," ME " " PHONE_M "," PHONE " " PHONE_M "," PHONE_APP " " TABLET_M "," TABLET
		                        " " LAPTOP_M "," LAPTOP " " SERVER_M "," SERVER "\n");
	if (!strcmp(line, "list lost 0"))
		return (size_t)snprintf(reply, cap, phone_lost ? "ok 0 1 0 " PHONE ",1700000000,none\n" : "ok 0 0 0\n");
	if (!strcmp(line, "list ring 0"))
		return (size_t)snprintf(reply, cap, "ok 0 1 0 there," PHONE ",%s,phone\n", ring_state);
	for (const auto &d : each) {
		char name[128], keeps[128];

		snprintf(name, sizeof name, "get setting host=%s host/name", d.key);
		snprintf(keeps, sizeof keeps, "get setting host=%s location/enabled", d.key);
		if (!strcmp(line, name) && d.name[0])
			return (size_t)snprintf(reply, cap, "ok host %s\n", d.name);
		if (!strcmp(line, keeps) && d.keeps[0])
			return (size_t)snprintf(reply, cap, "ok host %s\n", d.keeps);
	}
	if (!strcmp(line, "get setting host=" PHONE_APP " host/program"))
		return (size_t)snprintf(reply, cap, "ok host fuzzypickles\n");
	return (size_t)snprintf(reply, cap, !strncmp(line, "list ", 5) ? "ok 0 0\n" : "ok absent\n");
}

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (slow_ms) {
		slow_asks++;
		const bool in_window = QThread::currentThread() == QCoreApplication::instance()->thread();
		slow_in_window += in_window;
		if (in_window)
			printf("in the window's own thread: %s\n", line);
		QThread::msleep((unsigned long)slow_ms);
	}
	if (silent)
		return 0;
	if (!strcmp(line, "list sibling 0") || !strcmp(line, "list machine") || !strcmp(line, "list lost 0") || !strcmp(line, "list ring 0")
	    || !strcmp(line, "list root") || !strcmp(line, "list alarm 0") || !strcmp(line, "get trusted-k")
	    || !strncmp(line, "get setting host=", 17) || !strncmp(line, "get hostup ", 11))
		return devices(line, reply, cap);
	if (!strncmp(line, "add ring ", 9) || !strncmp(line, "remove ring ", 12) || !strncmp(line, "set setting host=", 17)
	    || !strncmp(line, "add lost machine ", 17) || !strncmp(line, "remove lost machine ", 20)) {
		snprintf(told_device, sizeof told_device, "%s", line);
		if (strstr(line, " lost machine "))
			phone_lost = line[0] == 'a';
		if (!strncmp(line, "set setting", 11) && keep_refused)
			return (size_t)snprintf(reply, cap, "denied that host lets no other set this\n");
		if (!strncmp(line, "add ring ", 9))
			return (size_t)snprintf(reply, cap, "ok there," PHONE ",%s,phone\n", ring_state);
		return (size_t)snprintf(reply, cap, strstr(line, " lost machine ") ? "ok 1 0 0 4 -\n" : line[0] == 'r' ? "ok 1\n" : "ok\n");
	}
	if (!strcmp(line, "fetch stream location")) {
		own_asks++;
		return (size_t)snprintf(reply, cap, own_ask_refused ? "error too many are asked for already\n" : "ok\n");
	}
	if (devices_on && laptop_claims && !strcmp(line, "list location 0"))
		return (size_t)snprintf(reply, cap, "ok 2 0 dd01000000000000,3,0,59.1000000,18.0600000,1700000000,-,-,8,8,-,0,- "
		                                    "dd04000000000000,1,0,59.9900000,18.0600000,1700003590,-,-,20,20,-,0,-\n");
	if (devices_on && !strcmp(line, "list location 0"))
		return (size_t)snprintf(reply, cap,
		                        phone_placed ? "ok 4 0 aaaa000000000000,9,0,59.3300000,18.0600000,1700003590,-,-,5,5,-,0,- "
		                                       "dd01000000000000,3,0,59.1000000,18.0600000,1700000000,-,-,8,8,-,0,- "
		                                       "dd02000000000000,4,0,59.3400000,18.0600000,1700003420,-,-,20,20,-,0,- "
		                                       "c0c0000000000000,4,0,59.3400000,18.0600000,1700003540,-,-,10,10,-,0,bob\n"
		                                     : "ok 3 0 aaaa000000000000,9,0,59.3300000,18.0600000,1700003590,-,-,5,5,-,0,- "
		                                       "dd04000000000000,1,0,59.3400000,18.0600000,1700003420,-,-,20,20,-,0,- "
		                                       "c0c0000000000000,4,0,59.3400000,18.0600000,1700003540,-,-,10,10,-,0,bob\n");
	{
		char key[48];

		if (sscanf(line, "get schema %47s", key) == 1 && !strncmp(key, "location/", 9))
			return (size_t)snprintf(reply, cap, "ok %s,text,%s,0,64,-,-,-,a%%20setting\n", key,
			                        !strncmp(key, "location/share", 14) || !strcmp(key, "location/follow")
			                                ? "estate"
			                                : "host");
		if ((sscanf(line, "get setting here %47s", key) == 1 || sscanf(line, "get setting estate %47s", key) == 1)
		    && !strncmp(key, "location/", 9)) {
			const QString v = loc_cells.value(QString::fromLatin1(key));
			if (v.isEmpty())
				return (size_t)snprintf(reply, cap, "ok absent\n");
			return !strncmp(line, "get setting here", 16)
			               ? (size_t)snprintf(reply, cap, "ok host 2 %s\n", v.toUtf8().constData())
			               : (size_t)snprintf(reply, cap, "ok 2 %s\n", v.toUtf8().constData());
		}
		char scope[16], value[32];
		if (sscanf(line, "set setting %15s %47s %31s", scope, key, value) == 3 && !strncmp(key, "location/", 9)) {
			loc_cells.insert(QString::fromLatin1(key), QString::fromLatin1(value));
			loc_said += QString::fromUtf8(line) + QStringLiteral("; ");
			return (size_t)snprintf(reply, cap, "ok\n");
		}
		if (sscanf(line, "remove setting %15s %47s", scope, key) == 2 && !strncmp(key, "location/", 9)) {
			loc_cells.remove(QString::fromLatin1(key));
			loc_said += QString::fromUtf8(line) + QStringLiteral("; ");
			return (size_t)snprintf(reply, cap, "ok\n");
		}
	}
	if (!strcmp(line, "list retention"))
		return rules_listed(host_rules, reply, cap);
	if (!strcmp(line, "list estate-retention"))
		return rules_listed(estate_rule.isEmpty() ? QStringList() : QStringList{ estate_rule }, reply, cap);
	if (!strncmp(line, "add retention ", 14u)) {
		if (refuse_rules)
			return (size_t)snprintf(reply, cap, "error the rule store is full\n");
		host_rules << QString::fromUtf8(line + 14);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strncmp(line, "remove retention ", 17u)) {
		host_rules.removeAll(QString::fromUtf8(line + 17));
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	/* ON, AND NOTHING HAS EVER GIVEN A FIX: no gpsd, no platform. */
	if (!strcmp(line, "get location") && never_fixed)
		return (size_t)snprintf(reply, cap, "ok 1 off 30 10 5 0 0 -\n");
	if (!strcmp(line, "get location") && platform_off)
		return (size_t)snprintf(reply, cap, "ok 1 down 30 10 5 0 1700003500 -\n");
	if (!strcmp(line, "get location"))
		return (size_t)snprintf(reply, cap, "ok 1 off 30 10 5 0 1700003500 platform\n");
	if (!strcmp(line, "get identity"))
		return (size_t)snprintf(reply, cap, "ok %s %s\n", ME, ROOT);
	/* THIS HOST AT 59.33 N 18.06 E; BOB ABOUT 1.1 KM NORTH, A MINUTE OLD;
	 * EVE COARSE, TWO HOURS OLD. */
	if (!strcmp(line, "list location 0") && no_self)
		return (size_t)snprintf(reply, cap,
		                        "ok 1 0 c0c0000000000000,4,0,59.3400000,18.0600000,1700003540,-,-,10,10,-,0,bob\n");
	/* DAN'S FIRST FIX, which puts him between bob and eve (sec 1989). */
	if (!strcmp(line, "list location 0") && dan_shares)
		return (size_t)snprintf(reply, cap,
		                        "ok 4 0 aaaa000000000000,9,0,59.3300000,18.0600000,1700003590,-,-,5,5,-,0,- "
		                        "c0c0000000000000,4,0,59.3400000,18.0600000,1700003540,-,-,10,10,-,0,bob "
		                        "d0d0000000000000,3,0,59.3500000,18.0600000,1700003580,-,-,10,10,-,0,dan "
		                        "e0e0000000000000,2,0,59.3000000,18.1000000,1699996400,-,-,1000,1000,-,1,eve\n");
	if (!strcmp(line, "list location 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 3 0 aaaa000000000000,9,0,59.3300000,18.0600000,1700003590,-,-,5,5,-,0,- "
		                        "c0c0000000000000,4,0,59.3400000,18.0600000,1700003540,-,-,10,10,-,0,bob "
		                        "e0e0000000000000,2,0,59.3000000,18.1000000,1699996400,-,-,1000,1000,-,1,eve\n");
	/* BOB IS GRANTED THIS HOST'S POSITION TO ABOUT 1 KM; EVE NOTHING. */
	if (contacts_away && !strcmp(line, "list contact 0"))
		return (size_t)snprintf(reply, cap, "error the store refused\n");
	if (!strcmp(line, "list contact 0"))
		return (size_t)snprintf(reply, cap, "ok 4 0 bob,%064d eve,%064d dan,%064d gone,%064d,suspended\n",
		                        0, 0, 0, 0);
	if (!strcmp(line, "list stream location granted 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 bob,1\n");
	snprintf(last, sizeof last, "%s", line);
	if (host_only && (!strncmp(line, "grant stream location ", 22) || !strncmp(line, "revoke stream location ", 23)))
		return (size_t)snprintf(reply, cap, "ok host\n");
	return (size_t)snprintf(reply, cap, "ok\n");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_location_view v(node, nullptr);

	v.set_now(NOW);
	QStringList told;
	v.on_chosen([&told](const QString &name) { told << name; });
	CHECK(v.refresh(), "the positions were not read");
	CHECK(v.own().contains("every 30 s from this device's location service") && v.own().contains("Your newest position was taken ")
	              && v.own().contains(" ago") && !v.own().contains("59.33000")
	              && v.own().startsWith("Your position is taken") && !v.own().contains("host"),
	      "this user's sampling or their own fix was not said, in their words");
	/* NEVER FIXED IS NOT STOPPED (fuzzypickles' walk, 20261224T0251Z). */
	never_fixed = 1;
	CHECK(v.refresh() && v.own().startsWith("Your position is to be taken, and none has come yet."),
	      "a host that never had a fix was said to have a source that stopped");
	never_fixed = 0;
	CHECK(v.refresh(), "fixture: sampling again");
	/* THE PLATFORM'S OWN REASON (fuzzypickles' Android walk, item 13):
	 * asked of the host where the position is not taken, and said. */
	{
		int asked = 0;
		v.set_platform_reason([&asked]() {
			asked++;
			return QStringLiteral("this phone does not allow it its location");
		});
		const bool sampling_unasked = v.refresh() && !asked;
		platform_off = 1;
		CHECK(sampling_unasked && v.refresh() && asked == 1
		              && v.own().startsWith("Your position is not being taken: this phone does not allow it its location"),
		      "the platform's reason a position is not taken was not asked, or not said");
		v.set_platform_reason([]() { return QString(); });
		CHECK(v.refresh() && v.own().startsWith("Your position is not being taken: its source has stopped."),
		      "with no reason from the platform the node's words were not said");
		v.set_platform_reason(nullptr);
		platform_off = 0;
		(void)v.refresh();
	}
	{
		/* THE COORDINATES THE TOOLTIP, sec 1271, not the line. */
		bool tipped = false;
		for (QLabel *l : v.findChildren<QLabel *>())
			tipped = tipped || (l->text() == v.own() && l->toolTip() == "59.33000, 18.06000");
		CHECK(tipped, "this user's coordinates were not the own line's tooltip");
	}
	/* THE FIRST CONTACT CHOSEN, AND TOLD ONCE, sec 1233. */
	CHECK(v.chosen() == "bob" && told == QStringList({ "bob" }),
	      "the first contact was not chosen when nobody was, or the host was not told");
	CHECK(v.refresh() && told == QStringList({ "bob" }), "a refresh keeping bob told the host again");
	QStringList rows = v.rows();
	/* DAN SHARES NOTHING BACK and still has a row to be granted from,
	 * sec 1119; a suspended contact has none. */
	CHECK(rows.size() == 3 && rows.value(2).startsWith("dan | not asked yet: Ask where they are"),
	      "not one row a contact, or dan, never asked, had none or was said not to share");
	CHECK(rows.value(0).startsWith("bob | 59.34000, 18.06000 | within 10 m | 1 min ago")
	              && rows.value(0).contains("km") && rows.value(0).endsWith(QString::fromUtf8("N 0\xc2\xb0")),
	      "bob's fix, its age, its distance or its direction north, in degrees too, was not said");
	/* THE BADGES, sec 1197: bob fresh, an arrow north and a distance; eve two
	 * hours old, her age and stale; dan, who shares nothing, none. */
	CHECK(v.badge_for("bob").startsWith(QString::fromUtf8("\xe2\x86\x91 ")) && v.badge_for("bob").contains("km")
	              && !v.badge_is_stale("bob"),
	      "bob's fresh badge was not an arrow north and a distance");
	CHECK(v.badge_for("eve") == "2 h ago" && v.badge_is_stale("eve"), "eve's old fix was not her age, stale");
	CHECK(v.badge_for("dan").isEmpty() && !v.badge_is_stale("dan"), "dan, who shares nothing, had a badge");
	CHECK(v.map_url("bob").toString()
	              == "https://www.openstreetmap.org/?mlat=59.3400000&mlon=18.0600000#map=15/59.3400000/18.0600000",
	      "bob's place was not a map link");
	CHECK(rows.value(1).contains("coarse") && rows.value(1).contains("2 h ago"),
	      "a coarse fix was not said so, or its age was wrong");

	/* WHAT IS GRANTED, read back (sec 1119): bob to about 1 km, eve none. */
	v.select(1);
	CHECK(v.status().contains("do not share") && v.status().contains("eve"),
	      "eve was not said to be granted nothing");
	v.select(0);
	CHECK(v.precision() == 1 && v.status().contains("about 1 km"),
	      "bob's grant to about 1 km was not read back");
	/* THE ROSE, sec 1211: bob is due north. With no heading it is north-up
	 * and says so; facing east he is to the left, and his badge's arrow
	 * points left; facing south he is behind; facing 10 degrees, ahead.
	 * His fix gone stale, there is nothing to point at. */
	CHECK(v.rose()->needle_deg() == 0.0
	              && v.rose()->said().startsWith("bob is at 0 degrees from north; this device's heading is not known"),
	      "with no heading, the rose was not north-up and said so");
	v.set_heading(90.0);
	CHECK(v.rose()->needle_deg() == 270.0 && v.rose()->said() == "bob is 90 degrees to your left."
	              && v.badge_for("bob").startsWith(QString::fromUtf8("\xe2\x86\x90 ")),
	      "facing east, bob due north was not to the left, needle and badge");
	v.set_heading(180.0);
	CHECK(v.rose()->said() == "bob is behind you.", "facing south, bob due north was not behind");
	v.set_heading(10.0);
	CHECK(v.rose()->said() == "bob is straight ahead.", "within 15 degrees was not straight ahead");
	v.set_now(NOW + FZN_LOCATION_VIEW_FRESH_S + 120u);
	v.select(1);
	v.select(0);
	CHECK(v.rose()->needle_deg() < 0.0 && v.rose()->said() == "No one to point at.",
	      "bob's fix, gone stale, was pointed at");
	v.set_now(NOW);
	v.clear_heading();
	v.select(0);
	CHECK(v.badge_for("bob").startsWith(QString::fromUtf8("\xe2\x86\x91 ")) && v.rose()->needle_deg() == 0.0,
	      "with the heading cleared, the badge and the rose were not north-up again");
	CHECK(v.fetch() && !strcmp(last, "fetch stream location bob"), "bob was not asked where he is");
	last[0] = '\0';
	CHECK(!v.fetch() && !last[0] && v.status().startsWith("bob was asked 0 s ago"),
	      "asking bob again at once was sent, or not said with when he was asked");
	v.set_now(NOW + FZN_LOCATION_VIEW_ASK_GAP_S);
	CHECK(v.fetch() && !strcmp(last, "fetch stream location bob"), "bob could not be asked again after the gap");
	/* A REFRESH KEEPS THE PERSON'S PLACE, sec 1225: bob still chosen, by
	 * name, the rose still at him, and the answer to asking him still said;
	 * then a choice's own words are the view's to say again. */
	{
		QTableWidget *t = v.findChild<QTableWidget *>();

		CHECK(t && t->horizontalHeader()->sectionResizeMode(1) == QHeaderView::ResizeToContents,
		      "a position was wrapped into its column's default width");
		CHECK(v.refresh() && t && t->currentRow() >= 0 && t->item(t->currentRow(), 0)
		              && t->item(t->currentRow(), 0)->text() == "bob" && v.rose()->said().contains("bob")
		              && v.status() == "Asked bob where they are.",
		      "a refresh dropped bob, the rose's target, or the answer to asking him");
		v.select(1);
		CHECK(v.refresh() && t->item(t->currentRow(), 0)->text() == "eve" && v.status().contains("do not share"),
		      "a refresh after choosing eve did not keep her, with her grant said");
		/* A FINGER DOWN ON EVE, and dan's first fix moving her down meanwhile:
		 * the table waits for it to be let go, so the row let go of is
		 * the one pressed (sec 1989). */
		v.show();
		app.processEvents();
		int shown = 0;
		while (shown < t->columnCount() - 1 && t->isColumnHidden(shown))
			shown++;
		const QPoint on = t->visualItemRect(t->item(1, shown)).center();
		/* WHO IS UNDER THE FINGER: the row's name, whichever column shows. */
		const auto under = [t, &on]() {
			QTableWidgetItem *at = t->itemAt(on);
			return at && t->item(at->row(), 0) ? t->item(at->row(), 0)->text() : QString();
		};
		const QString pressed = under();
		{
			QMouseEvent press(QEvent::MouseButtonPress, on, t->viewport()->mapToGlobal(on), Qt::LeftButton,
			                  Qt::LeftButton, Qt::NoModifier);
			QCoreApplication::sendEvent(t->viewport(), &press);
		}
		dan_shares = 1;
		(void)v.refresh();
		CHECK(pressed == "eve" && under() == "eve",
		      "a refresh under a finger held on the table moved another person under it");
		{
			QMouseEvent release(QEvent::MouseButtonRelease, on, t->viewport()->mapToGlobal(on), Qt::LeftButton,
			                    Qt::NoButton, Qt::NoModifier);
			QCoreApplication::sendEvent(t->viewport(), &release);
		}
		/* AS SOON AS IT IS LET GO, by qtkit_refill, which looks every 50 ms
		 * (sec 2045). */
		QElapsedTimer waited;
		waited.start();
		do
			QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
		while (!(t->item(1, 0) && t->item(1, 0)->text() == "dan") && waited.elapsed() < 2000);
		CHECK(t->item(1, 0) && t->item(1, 0)->text() == "dan" && t->item(t->currentRow(), 0)->text() == "eve",
		      "once the finger was let go, the table held for it was not filled, or lost eve");
		dan_shares = 0;
		(void)v.refresh();
		v.hide();
		v.select(0);
	}
	v.set_now(NOW);
	v.set_precision(0);
	CHECK(v.share(true) && !strcmp(last, "grant stream location bob 0"),
	      "this user's position was not granted to bob exactly");
	v.set_precision(2);
	CHECK(v.share(true) && !strcmp(last, "grant stream location bob 2") && v.status().contains("10 km"),
	      "the precision chosen was not the one granted");
	CHECK(v.share(false) && !strcmp(last, "revoke stream location bob"),
	      "this user's position was not taken back from bob");
	/* ON THIS DEVICE ALONE, sec 2028: the others still serve it, and said so. */
	host_only = 1;
	CHECK(v.share(false) && v.status().startsWith("Stopped on this device only: bob still sees your position")
	              && !v.status().contains("no longer"),
	      "a share stopped on this device alone was said to be stopped everywhere");
	CHECK(v.share(true) && v.status().startsWith("bob sees your position from this device only"),
	      "a share given on this device alone was said to be given from every device");
	host_only = 0;

	/* THE BEARING AND HOW FAR AS NUMBERS, and the map through the opener
	 * given, sec 1233. */
	{
		double deg = -1.0, metres = -1.0;
		QUrl opened;

		v.select(0);
		CHECK(v.bearing_to("bob", &deg, &metres) && deg >= 0.0 && deg < 360.0 && metres > 0.0,
		      "bob's bearing and distance were not given as numbers");
		v.set_map_opener([&opened](const QUrl &url) {
			opened = url;
			return true;
		});
		CHECK(v.show_on_map() && opened == v.map_url("bob") && !opened.isEmpty(),
		      "Show on a map did not go through the opener given");
		CHECK(told.last() == "bob", "fixture: bob chosen");
	}

	v.select(2);
	v.set_precision(1);
	CHECK(v.share(true) && !strcmp(last, "grant stream location dan 1"),
	      "dan, who shares nothing back, was not granted this host's position");
	/* THE ONE CHOSEN UNREAD, sec 2025: the contacts not read, dan has no
	 * row; the first was chosen for the person, and Share went to bob. */
	contacts_away = 1;
	last[0] = '\0';
	CHECK(v.refresh() && v.chosen().isEmpty()
	              && v.status() == "dan is not in the list just now, so nothing is chosen; choose a contact again."
	              && !v.share(true) && !last[0],
	      "dan unread, another contact was chosen for the person and Share went there");
	CHECK(v.refresh() && v.chosen().isEmpty() && !v.share(true) && !last[0],
	      "dan still unread, another contact was chosen for the person at the next refresh");
	contacts_away = 0;
	CHECK(v.refresh() && v.chosen() == "dan", "dan back in the list was not chosen again");
	v.select(2);

	{
		QTableWidget *t = v.findChild<QTableWidget *>();

		v.show();
		v.resize(300, 600);
		app.processEvents();
		/* ONE COLUMN ON A PHONE, sec 1233: who, with how far and how long
		 * ago under it; no row numbers, no header. */
		CHECK(t && t->isColumnHidden(0) && t->isColumnHidden(1) && t->isColumnHidden(4) && !t->isColumnHidden(5)
		              && t->item(0, 5)->text().startsWith("bob\n") && t->item(0, 5)->text().contains(" ago")
		              && !t->verticalHeader()->isVisible() && !t->horizontalHeader()->isVisible(),
		      "a phone's width did not show one column of who, how far and how long ago");
		/* A ROW A REFRESH MAKES FITS ITS TWO LINES on a phone, as one a
		 * resize fitted does (fuzzypickles, inbox 20261206T1900Z): dan's,
		 * which every refill appends. */
		CHECK(v.refresh() && t && t->rowCount() == 3
		              && t->rowHeight(2) >= 2 * t->fontMetrics().lineSpacing(),
		      "a row a refresh added kept one line's height, its second line cut");
		/* A PIXEL'S 411 dp IS A PHONE, sec 1271: below 600. */
		v.resize(411, 600);
		app.processEvents();
		CHECK(t && t->isColumnHidden(0) && !t->isColumnHidden(5), "a Pixel's width was not a phone's");
		v.resize(800, 600);
		app.processEvents();
		CHECK(t && !t->isColumnHidden(0) && !t->isColumnHidden(1) && t->isColumnHidden(5)
		              && t->horizontalHeader()->isVisible(),
		      "a desktop's width did not show the five columns");
		/* AND A HOST THAT KNOWS IT IS A PHONE SAYS SO, at any width. */
		fzn_phone_layout_pin(1);
		v.resize(801, 600);
		app.processEvents();
		CHECK(t && t->isColumnHidden(0) && !t->isColumnHidden(5), "a host's pinned phone layout was not taken");
		fzn_phone_layout_pin(-1);
		v.resize(800, 600);
		app.processEvents();
		CHECK(t && !t->isColumnHidden(0), "unpinned, the width did not decide again");
		v.hide();
	}
	/* NO FIX OF ITS OWN, sec 1197: said why no distance shows, and bob's
	 * badge his age, there being nothing to measure from. */
	no_self = 1;
	CHECK(v.refresh() && v.own().contains("turn Location on") && v.own().contains("Show on a map")
	              && v.badge_for("bob") == "1 min ago",
	      "a host with no fix of its own did not say why, or measured from nothing");
	no_self = 0;

	/* HOW LONG POSITIONS ARE KEPT, sec 1610: the default is no rule and
	 * says so; a week chosen is one rule, a day after it replaces it; a
	 * span typed as a rule is shown as itself; the estate's rule is said
	 * beside the choice; a refusal keeps the choice there was; and the
	 * default chosen leaves no rule at all. */
	CHECK(v.refresh() && v.keep() == 0u && v.keep_said().contains("as many as there is room for")
	              && !v.keep_said().contains("rule"),
	      "the default was not shown, or said a rule there is none of");
	CHECK(v.set_keep(7u * 86400u) && host_rules == QStringList{ "prune streams text=location age 7d" }
	              && v.keep() == 7u * 86400u && v.keep_said().contains("for a week"),
	      "a week chosen was not one rule, read back");
	CHECK(v.set_keep(86400u) && host_rules == QStringList{ "prune streams text=location age 1d" }
	              && v.keep() == 86400u,
	      "a day chosen after a week left two rules");
	host_rules = QStringList{ "prune streams text=location age 3d" };
	estate_rule = "prune streams age 30d";
	CHECK(v.refresh() && v.keep() == 3u * 86400u && v.keep_said().contains("for 3 days")
	              && v.keep_said().contains("The estate's rule applies too: prune streams age 30d"),
	      "a span typed as a rule, or the estate's rule, was not said");
	refuse_rules = 1;
	CHECK(!v.set_keep(86400u) && v.keep() == 3u * 86400u && v.keep_said().contains("full")
	              && host_rules == QStringList{ "prune streams text=location age 3d" },
	      "a refused choice was shown as kept, or the old rule went");
	refuse_rules = 0;
	estate_rule.clear();
	CHECK(v.set_keep(0u) && host_rules.isEmpty() && v.keep() == 0u,
	      "the default chosen left a rule behind");

	silent = 1;
	CHECK(!v.refresh() && v.status() == "The node did not answer.", "a silent node was not said so");

	/* NO WIDER THAN A 320 px SCREEN, sec 1503: a phone's cover screen. */
	CHECK(v.minimumSizeHint().width() <= 320, "the view is wider than a 320 px cover screen");

	/* MORE CHOICES (sec 1705): this device's position, how often, what new
	 * contacts see, following -- each a setting, a default cleared. The
	 * node answering again. */
	silent = 0;
	loc_said.clear();
	v.choose_sample(true);
	CHECK(loc_said == "set setting host location/enabled on; " && v.samples(), "keeping this device's position was not set");
	loc_said.clear();
	v.choose_every(2);
	CHECK(loc_said == "set setting host location/every 900; " && v.every() == 2, "every fifteen minutes was not set");
	loc_said.clear();
	v.choose_every(0);
	CHECK(loc_said == "remove setting host location/every; " && v.every() == 0, "the default 30 s did not clear the setting");
	loc_said.clear();
	v.choose_share_new(3);
	CHECK(loc_said.contains("set setting estate location/share-new-precision 2; ")
	              && loc_said.contains("set setting estate location/share-new on; ") && v.share_new() == 3,
	      "new contacts shown to about 10 km was not set");
	CHECK(v.status().contains("to about 10 km, the first time"), "what a new contact sees was not said");
	loc_said.clear();
	/* OFF IS WRITTEN, sec 2117: a clear follows the default, which a
	 * product's profile may make on and a revision moves, so a person's off
	 * came back on after an update (fuzzypickles, 20261226T1735Z). */
	v.choose_share_new(0);
	CHECK(loc_said.contains("set setting estate location/share-new off; ") && v.share_new() == 0
	              && !loc_said.contains("remove setting estate location/share-new; "),
	      "not shared was not written as off");
	{
		bool default_said = false;
		for (QComboBox *c : v.findChildren<QComboBox *>())
			for (int k = 0; k < c->count(); k++)
				default_said = default_said || c->itemText(k) == "Not shared (default)";
		CHECK(!default_said, "not shared was called the default, which a product may make shared");
	}
	loc_said.clear();
	v.choose_sample(false);
	CHECK(!v.samples() && loc_said == "set setting host location/enabled off; "
	              && loc_cells.value("location/enabled") == "off",
	      "no longer keeping the position was not written as off");
	loc_said.clear();
	v.choose_follow(false);
	CHECK(loc_said == "set setting estate location/follow off; ", "not following was not written as off");
	{
		QCheckBox *more = nullptr;
		for (QCheckBox *c : v.findChildren<QCheckBox *>())
			if (c->text() == "More choices")
				more = c;
		if (more)
			more->setChecked(true);
		CHECK(more && v.minimumSizeHint().width() <= 320, "the choices made the view wider than a 320 px screen");
		/* ONE PRESS OF THE DEVICE'S OWN NOTICE, sec 2197, leads to where it is stopped. */
		if (more)
			more->setChecked(false);
		v.show();
		v.show_own_choices();
		QCheckBox *keeps = nullptr;
		for (QCheckBox *c : v.findChildren<QCheckBox *>())
			if (c->text().startsWith("Keep a record of where"))
				keeps = c;
		CHECK(more && more->isChecked() && keeps && keeps->isVisible() && v.focusWidget() == keeps,
		      "where the position is stopped was not shown and ready to be pressed");
		/* AND IN SIGHT on a page a phone scrolls, sec 2241: the focus alone left it below. */
		if (more && keeps) {
			QScrollArea page;

			more->setChecked(false);
			page.setWidgetResizable(true);
			page.resize(412, 300);
			page.setWidget(&v);
			page.show();
			QApplication::processEvents();
			v.show_own_choices();
			for (int i = 0; i < 5; i++)
				QApplication::processEvents();
			const QRect at(keeps->mapTo(page.viewport(), QPoint(0, 0)), keeps->size());

			CHECK(page.verticalScrollBar()->maximum() > 0, "fixture: the page does not scroll");
			CHECK(page.viewport()->rect().contains(at.center()), "where the position is stopped was opened out of sight");
			page.takeWidget();
			v.setParent(nullptr);
		}
		v.hide();
	}
	/* A CHOICE REFUSED IS SAID, never "keeps its position now" over it. */
	silent = 1;
	v.choose_sample(true);
	CHECK(v.status().startsWith("Not changed:"), "a refused choice was said to have been made");
	silent = 0;
	CHECK(0, "deliberate");
	failures--;
	/* AT A PHONE'S FONT SCALE 1.5, 412 px wide, nothing scrolls sideways
	 * (fuzzypickles' walk). */
	{
		QStringList wide;
		const int width = fzn_test_width_at_scale(&v, 1.5, 412, &wide);

		CHECK(width <= 412, "at font scale 1.5 the view is wider than a 412 px phone");
		if (width > 412)
			fprintf(stderr, "  %d px; alone wider: %s\n", width, qPrintable(wide.join(QStringLiteral(", "))));
	}
	/* NOT ASKED, WAITING, OR NOTHING CAME, sec 2016: "not shared with you"
	 * was said of dan before anybody had asked him. */
	{
		const QHash<QString, QString> cells = loc_cells;
		const int shared = dan_shares;

		loc_cells.clear();
		dan_shares = 0;
		fzn_location_view w(node, nullptr);
		w.set_now(NOW);
		CHECK(w.refresh() && w.rows().value(2).startsWith("dan | not asked yet: Ask where they are")
		              && w.rows().value(2).endsWith("| "),
		      "dan, never asked, was not said to be not asked yet");
		w.select(2);
		last[0] = '\0';
		CHECK(w.fetch() && !strcmp(last, "fetch stream location dan")
		              && w.rows().value(2).startsWith("dan | asked; waiting for their answer"),
		      "dan, just asked, was not said to be waited for");
		w.set_now(NOW + FZN_LOCATION_VIEW_ANSWER_S);
		CHECK(w.refresh() && w.rows().value(2).startsWith("dan | asked; nothing came: not shared with you, or not reached"),
		      "dan, asked a round ago and silent, was not said to share nothing or not be reached");
		/* FOLLOWING, the node asks everybody: nobody is "not asked". */
		loc_cells.insert(QStringLiteral("location/follow"), QStringLiteral("on"));
		fzn_location_view f(node, nullptr);
		f.set_now(NOW);
		CHECK(f.refresh() && f.rows().value(2).startsWith("dan | asked; nothing came"),
		      "while following, dan was said not to be asked");
		loc_cells = cells;
		dan_shares = shared;
	}
	/* ONE'S OWN DEVICES ON THE MAP, sec 2190. */
	{
		CHECK(v.devices().isEmpty(), "a person with one device was shown a list of others");
		const QHash<QString, QString> cells = loc_cells;

		loc_cells.clear();
		devices_on = 1;
		own_asks = 0;
		const auto settle = [&app](const fzn_location_view &of) {
			QElapsedTimer waited;

			waited.start();
			do
				app.processEvents(QEventLoop::AllEvents, 20);
			/* LONG, as it ends at once where the view is done: given 5 s, a loaded machine ran out of them, and
			 * what was timed for one case fell on the next one's view. */
			while (of.devices_busy() && waited.elapsed() < 60000);
			return !of.devices_busy();
		};
		fzn_location_view d(node, nullptr);
		QUrl opened;
		d.set_now(NOW);
		d.set_map_opener([&opened](const QUrl &url) {
			opened = url;
			return true;
		});
		CHECK(d.refresh() && settle(d) && !own_asks, "the own devices were not read, or asked with nobody looking");
		const QStringList is = d.devices();
		CHECK(is.size() == 4 && is.value(0).startsWith("phone | 59.34000, 18.06000 | within 20 m | 3 min ago | 1.1 km N"),
		      qPrintable("the phone's newest position, of either program of it, is not first: " + is.join(" / ")));
		CHECK(is.value(1).startsWith("laptop | none has come yet |") && is.value(2).startsWith("tablet | it does not keep its position |")
		              && is.value(3).startsWith("no name, 44444444 | it does not say that it keeps its position |"),
		      qPrintable("why no position is held was not said, or this device was listed: " + is.join(" / ")));
		CHECK(d.rows().size() == 3 && d.chosen() == "bob", "the devices came among the people");
		CHECK(d.chosen_device() == PHONE_M && d.device_said().isEmpty(), "the first device was not the one chosen, quietly");
		CHECK(d.rose()->said().startsWith("bob "), "a device chosen by nobody took the rose from the person");
		CHECK(d.device_on_map() && opened.toString().contains("mlat=59.3400000&mlon=18.0600000"), "the phone was not shown on the map");
		/* FROM THE LIST OF DEVICES, by a peer's key or the machine. */
		d.show_device(TABLET);
		CHECK(d.chosen_device() == TABLET_M && d.device_said().startsWith("tablet does not keep its position, so it cannot say where it is.")
		              && d.device_said().contains("only your own devices can ask it"),
		      qPrintable("one that keeps no position was not said to, or what letting it does: " + d.device_said()));
		CHECK(d.rose()->said() == "No one to point at." && !d.device_on_map(), "a device nobody can place was pointed at");
		d.show_device(PHONE_M);
		CHECK(d.rose()->said().startsWith("phone is at 0 degrees"), "the rose does not point at the device chosen");

		/* LOOKED AT, they are asked: once in half a minute, and quietly where that fails. */
		own_ask_refused = 1;
		d.show();
		CHECK(d.refresh() && settle(d) && own_asks == 1 && d.device_said().isEmpty(), "looked at, the devices were not asked, or a failure was said");
		own_ask_refused = 0;
		CHECK(d.refresh() && settle(d) && own_asks == 1, "they were asked again at once");
		d.set_now(NOW + 40u);
		CHECK(d.refresh() && settle(d) && own_asks == 2, "looked at still, they were not asked again");
		CHECK(d.devices().value(1).startsWith("laptop | asked; waiting for its answer"), "one asked was not said to be waited for");
		own_ask_refused = 1;
		CHECK(!d.ask_devices() && d.device_said().startsWith("Your devices were not asked where they are:"), "a person's own ask failed unsaid");
		own_ask_refused = 0;
		d.set_now(NOW);
		d.hide();

		/* MADE TO RING, and stopped, by its button. */
		QPushButton *rings = nullptr;
		for (QPushButton *b : d.findChildren<QPushButton *>())
			if (b->text() == "Make it ring" && b->parentWidget() != nullptr)
				rings = b;
		ring_state = "rings,100,-,-,-,0";
		if (rings)
			rings->click();
		CHECK(rings && settle(d) && !strcmp(told_device, "add ring " PHONE) && d.device_said().contains("It rings."),
		      qPrintable("the phone was not made to ring, or that not said: " + d.device_said()));
		CHECK(rings && rings->text() == "Stop it ringing" && d.device_actions().contains("Stop it ringing"), "one that rings is not offered to be stopped");
		ring_state = "ended,0,-,-,-,0"; /* or the node says that it rings on */
		CHECK(d.ring_device(false) && settle(d) && !strcmp(told_device, "remove ring " PHONE), "it was not told to stop");
		{
			/* HOW IT STANDS is read each second and a half. */
			QElapsedTimer waited;

			waited.start();
			while (!d.device_actions().contains("Make it ring") && waited.elapsed() < 60000)
				app.processEvents(QEventLoop::AllEvents, 20);
			CHECK(d.device_actions().contains("Make it ring") && rings && rings->text() == "Make it ring"
			              && (d.device_said().contains("Somebody ended it") || d.device_said().endsWith("It is told to ring no more.")),
			      qPrintable("that it rings no more was not read, or not shown: " + d.device_said() + "|" + d.device_actions().join(", ")
			                 + "|" + (rings ? rings->text() : QString())));
		}

		/* LET KEEP ITS POSITION, saying what that does; refused, why. */
		QString pick;
		QStringList offered;
		fzn_menu_set_exec([&](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
			for (QAction *a : menu->actions()) {
				offered << a->text();
				if (a->text() == pick || (pick == "Lost or stolen..." && a->text() == "Lost just now: keep what it did"))
					return a;
			}
			return nullptr;
		});
		QPushButton *more = nullptr;
		for (QPushButton *b : d.findChildren<QPushButton *>())
			if (b->text() == "More...")
				more = b;
		d.show_device(TABLET);
		pick = "Let it keep its position";
		if (more)
			more->click();
		CHECK(more && settle(d) && !strcmp(told_device, "set setting host=" TABLET " location/enabled on")
		              && d.device_said().startsWith("tablet keeps its position once it hears of this."),
		      qPrintable("the tablet was not let keep its position, or what that does not said: " + d.device_said()));
		CHECK(!offered.contains("Show on a map") && offered.contains("Make it ring"), "the menu offers what cannot be done");
		keep_refused = 1;
		CHECK(d.keep_device(true) && settle(d) && d.device_said().contains("lets no other set this") && !d.device_said().contains("keeps its position once"),
		      qPrintable("a refusal was said as done: " + d.device_said()));
		keep_refused = 0;
		d.show_device(PHONE);
		CHECK(d.device_actions().contains("Let it keep its position no more") && d.keep_device(false) && settle(d)
		              && strstr(told_device, " location/enabled off"),
		      "off was not written there");

		/* MARKED LOST, by the estate's own question: what that ends for it is said. */
		offered.clear();
		pick = "Lost or stolen...";
		if (more)
			more->click();
		CHECK(settle(d) && phone_lost && offered.contains("Lost just now: keep what it did"),
		      "marking it lost did not ask since when");
		(void)d.refresh();
		settle(d);
		CHECK(d.devices().value(0).startsWith("phone, marked as lost | 59.34000") && !d.device_actions().filter("keep its position").size()
		              && d.device_actions().contains("It was found") && d.device_actions().contains("Make it ring"),
		      qPrintable("one marked lost is not first, or is told what it cannot hear: " + d.device_actions().join(", ")));
		fzn_location_view e(node, nullptr);
		e.set_now(NOW);
		CHECK(e.refresh() && settle(e) && e.device_said().startsWith("phone is marked as lost, so this device asks it no more: this is where it was last."),
		      qPrintable("what marking it lost ends was not said: " + e.device_said()));
		phone_placed = 0;
		CHECK(e.refresh() && settle(e) && e.devices().value(0).startsWith("phone, marked as lost | not known here |")
		              && e.device_said().contains("no position of it is held here"),
		      "one lost and never placed was not said so");
		phone_placed = 1;
		pick = "It was found";
		if (more)
			more->click();
		CHECK(settle(d) && !phone_lost, "it was not found again");
		fzn_menu_set_exec(nullptr);

		/* THE ONE CHOSEN GONE FROM THE LIST: none is chosen in its place, by its button or under
		 * its menu, and that is said; back, it is chosen again. */
		{
			ring_state = "asking,0,-,-,-,0";
			fzn_location_view g(node, nullptr);
			QPushButton *g_ring = nullptr, *g_more = nullptr;
			const auto read_again = [&](int away) {
				phone_away = away;
				for (QPushButton *b : g.findChildren<QPushButton *>())
					if (b->text() == "Refresh")
						b->click();
				settle(g);
			};

			g.set_now(NOW);
			CHECK(g.refresh() && settle(g), "fixture: the devices");
			g.show_device(PHONE_M);
			settle(g);
			for (QPushButton *b : g.findChildren<QPushButton *>()) {
				if (b->text() == "More...")
					g_more = b;
				if (b->text() == "Make it ring")
					g_ring = b;
			}
			read_again(1);
			told_device[0] = '\0';
			if (g_ring)
				g_ring->click();
			settle(g);
			CHECK(g_ring && !told_device[0] && !g_ring->isEnabled() && g.chosen_device().isEmpty(),
			      qPrintable(QString("the phone gone, another was asked to ring: %1").arg(told_device)));
			CHECK(g.device_said() == "phone is not in the list of your devices now, so none is chosen. Choose one.",
			      qPrintable("that nothing is chosen is unsaid: " + g.device_said()));
			read_again(0);
			CHECK(g.chosen_device() == PHONE_M && g_ring && g_ring->isEnabled(), "back in the list, it is not chosen again");
			for (const bool chosen_since : { false, true }) {
				fzn_menu_set_exec([&](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
					read_again(1);
					if (chosen_since)
						g.show_device(LAPTOP_M);
					for (QAction *a : menu->actions())
						if (a->text() == "Lost or stolen..." || a->text() == "Lost just now: keep what it did")
							return a;
					return nullptr;
				});
				told_device[0] = '\0';
				if (g_more)
					g_more->click();
				settle(g);
				CHECK(!told_device[0], qPrintable(QString("the phone's menu marked another: %1").arg(told_device)));
				CHECK(!chosen_since || g.device_said().startsWith("Nothing was done: the menu was phone's"), qPrintable("unsaid: " + g.device_said()));
				read_again(0);
				g.show_device(PHONE_M);
				settle(g);
			}
			/* AND UNDER "since when", asked of the phone and answered after. */
			fzn_menu_set_exec([&](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
				for (QAction *a : menu->actions()) {
					if (a->text() == "Lost or stolen...")
						return a;
					if (a->text() == "Lost just now: keep what it did") {
						g.show_device(LAPTOP_M);
						return a;
					}
				}
				return nullptr;
			});
			told_device[0] = '\0';
			if (g_more)
				g_more->click();
			settle(g);
			CHECK(!told_device[0], qPrintable(QString("\"since when\" marked another: %1").arg(told_device)));
			fzn_menu_set_exec(nullptr);
		}
		/* THE VIEW CLOSED under its menu, a real one and the program's, and under "since when". Its room is
		 * written over as it goes, so that whatever is still read of it ends this test. */
		for (int how = 0; how < 3; how++) {
			void *const room = ::operator new(sizeof(fzn_location_view));
			auto *gone = new (room) fzn_location_view(node, nullptr);
			QPointer<fzn_location_view> left(gone);
			QPushButton *its_more = nullptr;
			const auto close = [&]() {
				if (!left)
					return;
				gone->~fzn_location_view();
				memset(room, 0xa5, sizeof(fzn_location_view));
			};

			gone->set_now(NOW);
			(void)gone->refresh();
			settle(*gone);
			gone->show();
			for (QPushButton *b : gone->findChildren<QPushButton *>())
				if (b->text() == "More...")
					its_more = b;
			if (how) {
				fzn_menu_set_exec([&](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
					for (QAction *a : menu->actions())
						if (how == 2 && a->text() == "Lost or stolen...")
							return a;
					QAction *const any = menu->actions().value(0);
					close();
					return any;
				});
			} else {
				QTimer::singleShot(100, gone, [&]() { close(); });
			}
			told_device[0] = '\0';
			if (its_more)
				its_more->click();
			fzn_menu_set_exec(nullptr);
			CHECK(its_more && !left && !told_device[0], "the view closed under its menu, and something was done");
			close();
			::operator delete(room);
		}

		/* ONE THAT CALLS ITSELF THE PHONE'S MACHINE: its place is no place of the phone's, and marked as
		 * lost it is marked alone. */
		{
			laptop_claims = 1;
			fzn_location_view c(node, nullptr);
			c.set_now(NOW);
			CHECK(c.refresh() && settle(c), "fixture: the devices");
			const QStringList are = c.devices();
			CHECK(are.filter("phone | 59.10000").size() == 1 && are.filter("laptop, dd040000 | 59.99000").size() == 1 && are.size() == 4,
			      qPrintable("where the laptop is was shown as where the phone is: " + are.join(" / ")));
			c.show_device(LAPTOP);
			fzn_menu_set_exec([&](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
				for (QAction *a : menu->actions())
					if (a->text() == "Lost or stolen..." || a->text() == "Lost just now: keep what it did")
						return a;
				return nullptr;
			});
			told_device[0] = '\0';
			for (QPushButton *b : c.findChildren<QPushButton *>())
				if (b->text() == "More...")
					b->click();
			settle(c);
			fzn_menu_set_exec(nullptr);
			CHECK(!strncmp(told_device, "add lost machine " LAPTOP, 17 + 64),
			      qPrintable(QString("marked as lost, another was marked: %1").arg(told_device)));
			phone_lost = 0;
			laptop_claims = 0;
		}

		/* A NODE THAT TAKES ITS TIME: what the devices answered is read by itself, and the window moves
		 * meanwhile. */
		{
			fzn_location_view s(node, nullptr);
			QTimer beat;
			QElapsedTimer since, waited;
			qint64 longest = 0;

			s.set_now(NOW);
			CHECK(s.refresh() && settle(s) && s.ask_devices(), "fixture: asked where they are");
			/* AND THE VIEW OF BEFORE, which reads again 27 s after it asked: here, on a slow machine, and in the
			 * window's thread, which was taken for this one. */
			d.ask_from_threads(true);
			s.ask_from_threads(true);
			slow_asks = 0;
			slow_in_window = 0;
			slow_ms = 1500;
			beat.setInterval(5);
			QObject::connect(&beat, &QTimer::timeout, [&]() {
				longest = qMax(longest, since.elapsed());
				since.restart();
			});
			since.start();
			waited.start();
			beat.start();
			while ((!slow_asks || s.devices_busy()) && waited.elapsed() < 30000)
				app.processEvents(QEventLoop::AllEvents, 20);
			slow_ms = 0;
			printf("location: a node that takes 1500 ms an answer, asked %d times: the window stood still for %lld ms at most\n",
			       slow_asks.load(), (long long)longest);
			/* WHICH THREAD WAITED, and not for how long the window stood: on a loaded machine that was past
			 * a second with nothing at fault, in 9 runs of 12. */
			CHECK(slow_asks && !slow_in_window, "the window stood still while it was read where the devices are");
		}

		/* THE NODE SAYS NOTHING for two hours: what stands is two hours older. */
		{
			fzn_location_view o(node, nullptr);
			o.set_now(NOW);
			CHECK(o.refresh() && settle(o) && o.rows().value(0).contains("1 min ago") && o.devices().value(0).contains("3 min ago"),
			      "fixture: what was read");
			silent = 1;
			o.set_now(NOW + 7200u);
			(void)o.refresh();
			settle(o);
			CHECK(o.rows().value(0).contains("| 2 h ago |") && o.devices().value(0).contains("| 2 h ago |") && o.own().contains("taken 2 h ago"),
			      qPrintable("with the node silent, what is old is said to be new: " + o.rows().value(0) + " / " + o.devices().value(0) + " / " + o.own()));
			silent = 0;
			CHECK(o.refresh() && settle(o), "fixture: the node again");
		}

		/* AT A PHONE'S WIDTH, the devices or the people, a button for each; else both. */
		{
			fzn_location_view p(node, nullptr);
			QPushButton *people = nullptr, *own = nullptr;

			p.set_now(NOW);
			p.resize(360, 640);
			p.show();
			CHECK(p.refresh() && settle(p), "fixture: the devices");
			app.processEvents();
			for (QPushButton *b : p.findChildren<QPushButton *>()) {
				if (b->text() == "People")
					people = b;
				if (b->text() == "Your devices")
					own = b;
			}
			CHECK(people && own && !people->isHidden() && people->parentWidget()->isVisible() && p.shows_devices() && own->isChecked(),
			      "at a phone's width there is no choice of the two, or the devices whose place is known are not first");
			const int with_devices = p.sizeHint().height();
			fzn_test_shot(&p, "location_view-phone-devices");
			p.resize(360, 640);
			if (people)
				people->click();
			app.processEvents();
			const int with_people = p.sizeHint().height();
			CHECK(!p.shows_devices() && people && people->isChecked(), "the people do not take the devices' place");
			fzn_test_shot(&p, "location_view-phone-people");
			(void)p.refresh();
			settle(p);
			CHECK(!p.shows_devices(), "read again, the choice is undone");
			p.show_device(TABLET);
			settle(p);
			CHECK(p.shows_devices(), "a device asked for from its row elsewhere is out of sight");
			p.resize(1000, 700);
			app.processEvents();
			(void)p.refresh();
			settle(p);
			app.processEvents();
			const int both = p.sizeHint().height();
			CHECK(p.shows_devices() && people && !people->parentWidget()->isVisible(), "with room for both, one is hidden");
			{
				/* AS HIGH AS IT ASKS TO BE AT LEAST, nothing of it is under another. */
				QTableWidget *devices_table = nullptr;
				QPushButton *ring_it = nullptr;

				for (QTableWidget *t : p.findChildren<QTableWidget *>())
					if (t->accessibleName().contains("devices", Qt::CaseInsensitive))
						devices_table = t;
				for (QPushButton *b : p.findChildren<QPushButton *>())
					if (b->text() == "Make it ring" && b->isVisible())
						ring_it = b;
				for (const int high : { 700, 585 }) {
					p.resize(900, high);
					app.processEvents();
					printf("location: asked to be %d high, it is %d, its least %d\n", high, p.height(), p.minimumSizeHint().height());
					CHECK(devices_table && ring_it && ring_it->mapTo(&p, QPoint(0, 0)).y() >= devices_table->mapTo(&p, QPoint(0, devices_table->height())).y(),
					      "what can be done with a device lies over its list");
				}
				p.resize(1000, 700);
				app.processEvents();
			}
			printf("location: at 360 px it is %d high with the devices and %d with the people; at 1000 px, both, %d\n", with_devices, with_people, both);
			fzn_test_shot(&p, "location_view-desktop-devices");
		}

		/* SOMEBODY TYPING ON ANOTHER PAGE when a device asked for is read keeps the keys. */
		{
			QWidget desk;
			auto *line = new QLineEdit(&desk);
			auto *there = new fzn_location_view(node, nullptr, &desk);
			auto *col = new QVBoxLayout(&desk);

			col->addWidget(line);
			col->addWidget(there);
			there->set_now(NOW);
			desk.show();
			desk.activateWindow();
			for (int i = 0; i < 100 && QApplication::activeWindow() != &desk; i++)
				app.processEvents(QEventLoop::AllEvents, 20);
			there->show_device(LAPTOP_M);
			line->setFocus();
			settle(*there);
			CHECK(QApplication::focusWidget() == line && there->chosen_device() == LAPTOP_M, "the devices read, the keys were taken from who typed");
		}

		/* ASKED EVERY FIVE MINUTES, where this person turns it on: off by default and said why. */
		loc_said.clear();
		CHECK(!d.follows_own() && d.choose_follow_own(true) && loc_said == "set setting host location/follow-own on; " && d.follows_own()
		              && d.device_said().contains("every 5 minutes"),
		      "asking them on was not turned on for this device");
		loc_said.clear();
		CHECK(d.choose_follow_own(false) && loc_said == "set setting host location/follow-own off; " && !d.follows_own(), "off was not written");
		/* A LIMIT SET, none held may have been one too old. */
		host_rules = QStringList{ "prune streams text=location age 1d" };
		CHECK(d.refresh() && settle(d) && d.devices().value(1).startsWith("laptop | none has come, or it was older than a day"), "too old was not said as one reason");
		host_rules.clear();
		(void)d.refresh();

		CHECK(d.minimumSizeHint().width() <= 320, "the devices made the view wider than 320 px");
		QStringList wide;
		CHECK(fzn_test_width_at_scale(&d, 1.5, 412, &wide) <= 412, qPrintable("with devices, at font scale 1.5 it is wider than 412 px: " + wide.join(", ")));
		/* A FIELD GOES UNDER ITS NAME where the two are wider than the page, so the page asks for no more
		 * than the wider of them. */
		{
			QWidget page;
			auto *what = fzn_plain_label(QStringLiteral("Keep the positions of everybody:"), &page);
			auto *field = new QPushButton(QStringLiteral("for a month and a half"), &page);

			page.setLayout(fzn_field_row(what, field));
			CHECK(page.minimumSizeHint().width() < what->minimumSizeHint().width() + field->minimumSizeHint().width(),
			      "a field beside its name makes the page as wide as both");
		}
		CHECK(fzn_test_past_phone(&d).isEmpty(), qPrintable("locations are wider than a phone with large letters: " + fzn_test_past_phone(&d)));
		(void)d.refresh();
		settle(d);
		d.show_device(TABLET);
		fzn_test_shot(&d, "location_view_devices");
		devices_on = 0;
		loc_cells = cells;
	}
	fzn_test_shot(&v, "location_view");
	if (failures) {
		fprintf(stderr, "gui location_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui location_view_test: all %d checks passed\n", checks);
	return 0;
}
