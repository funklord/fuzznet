/*
 * reach_view_test -- how this host is reached, on a widget, sec 1134,
 * against a scripted node behind the ask callback: where two hosts agree
 * this one is seen from outside, one host found on this network with its
 * key, the relay's quota, asking again outside and here, a single report
 * said as unconfirmed, and a node that does not answer. And sec 1196:
 * every report a row with who said it and when, the one picked advertised
 * as `net/address`, a refused one said so, each host found with when it
 * was seen, the relay per peer, and a phone's width hiding what it can
 * do without.
 */

#include "../reach_view.h"
#include "shot.h"
#include "font_scale.h"

#include <QApplication>
#include <QAbstractItemView>
#include <QComboBox>
#include <QHeaderView>
#include <QPushButton>
#include <QTreeWidget>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                    \
	do {                                                                                 \
		checks++;                                                                    \
		if (!(cond)) {                                                               \
			failures++;                                                          \
			fprintf(stderr, "  FAIL reach_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                            \
	} while (0)

#define DESK "d0d0000000000000000000000000000000000000000000000000000000000001"

static int silent, alone, behind, refuse_address;
static char last_set[128];

static int relay_off;
static char relay_said[96];
/* THE ALLOWANCE, sec 1727: as this host holds it, empty for the default. */
static char quota[32];

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (silent)
		return 0;
	if (!strcmp(line, "get address"))
		return alone == 2 ? (size_t)snprintf(reply, cap,
		                                     "ok 2 1 0123456789abcdef,203.0.113.5,4000,1700000000 "
		                                     "fedcba9876543210,198.51.100.7,4100,1700000100\n")
		       : alone ? (size_t)snprintf(reply, cap, "ok 1 1 0123456789abcdef,203.0.113.5,4000,1700000000\n")
		             : (size_t)snprintf(reply, cap,
		                                "ok 2 2 0123456789abcdef,203.0.113.5,4000,1700000000 "
		                                "fedcba9876543210,203.0.113.5,4000,1700000100\n");
	/* WHO REPORTED, NAMED (sec 1803): this user's laptop, and bob's host. */
	if (!strcmp(line, "list sibling 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 1 0 0123456789abcdef000000000000000000000000000000000000000000000000,-,1,0,laptop\n");
	if (!strcmp(line, "list contact 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 bob,b0b0000000000000000000000000000000000000000000000000000000000001\n");
	if (!strcmp(line, "list device bob 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 1 0 fedcba9876543210000000000000000000000000000000000000000000000000,198.51.100.7,4100\n");
	if (!strcmp(line, "fetch address"))
		return (size_t)snprintf(reply, cap, "ok 3\n");
	if (!strcmp(line, "get lan"))
		return (size_t)snprintf(reply, cap, "ok 1 " DESK ",192.168.1.20,4000,1700000000\n");
	if (!strcmp(line, "fetch lan"))
		return (size_t)snprintf(reply, cap, "ok 2 192.168.1.255\n");
	if (!strcmp(line, "get sync-load"))
		return behind ? (size_t)snprintf(reply, cap, "ok 112 growing peers,40,60,30,growing\n")
		              : (size_t)snprintf(reply, cap, "ok 34 ok peers,2,9,3,steady\n");
	if (!strcmp(line, "get schema net/address"))
		return (size_t)snprintf(reply, cap, "ok net/address,address,host,0,253,-,-,advertised,where\n");
	/* RELAYING ON, before every other write (sec 1705). */
	if (!strcmp(line, "set setting host relay/enabled on")) {
		relay_off = 0;
		snprintf(relay_said, sizeof relay_said, "%s", line);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	/* RELAYING OFF, written (sec 2117). */
	if (!strcmp(line, "set setting host relay/enabled off")) {
		relay_off = 1;
		snprintf(relay_said, sizeof relay_said, "%s", line);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "get schema relay/quota"))
		return (size_t)snprintf(reply, cap, "ok relay/quota,count,host,0,1000000000000000000,104857600,-,bytes,relays\n");
	if (!strcmp(line, "get setting here relay/quota"))
		return quota[0] ? (size_t)snprintf(reply, cap, "ok host 0 %s\n", quota)
		                : (size_t)snprintf(reply, cap, "ok absent\n");
	if (!strncmp(line, "set setting host relay/quota ", 29)) {
		snprintf(quota, sizeof quota, "%s", line + 29);
		snprintf(relay_said, sizeof relay_said, "%s", line);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "remove setting host relay/quota")) {
		quota[0] = '\0';
		snprintf(relay_said, sizeof relay_said, "%s", line);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strncmp(line, "set setting ", 12)) {
		snprintf(last_set, sizeof last_set, "%s", line);
		return (size_t)snprintf(reply, cap, refuse_address ? "malformed not an address\n" : "ok\n");
	}
	if (!strcmp(line, "list log 0 I"))
		return (size_t)snprintf(reply, cap, "ok 1 0 1700000000000000,I,relay,0,a%%20peer%%20was%%20turned%%20away\n");
	if (!strcmp(line, "get relay"))
		return (size_t)snprintf(reply, cap, relay_off ? "ok 0 0 3600 0\n" : "ok 1 1048576 3600 1 abcdef0123456789,4096,0\n");
	/* RELAYING CHOSEN (sec 1705): the host's own setting. */
	if (!strcmp(line, "get schema relay/enabled"))
		return (size_t)snprintf(reply, cap, "ok relay/enabled,flag,host,0,1,off,-,-,relays\n");
	if (!strcmp(line, "remove setting host relay/enabled")) {
		relay_off = 1;
		snprintf(relay_said, sizeof relay_said, "%s", line);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	return (size_t)snprintf(reply, cap, "error no such thing\n");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	qputenv("TZ", "UTC"); /* a node's times read the same anywhere */
	QApplication app(argc, argv);
	fzn_reach_view v(node, nullptr);

	CHECK(v.refresh() && v.outside() == "Others see this host at 203.0.113.5:4000 (2 of 2 agree).",
	      "where others see this host, and how many agree, was not said");
	CHECK(v.found() == QStringList({ "192.168.1.20:4000 -- d0d0000000000000 -- 2023-11-14 22:13" }),
	      "the host found on this network was not named by its key, with when it was seen");
	CHECK(v.seen_by()
	              == QStringList({ "203.0.113.5:4000 -- laptop (01234567) -- 2023-11-14 22:13",
	                               "203.0.113.5:4000 -- bob's device (fedcba98) -- 2023-11-14 22:15" }),
	      "each report was not a row with who said it, by the name the person knows, and when");
	CHECK(v.relayed() == QStringList({ "abcdef0123456789 -- 4.0 KB of 1.0 MB -- 0" }),
	      "the relay was not said per peer, used against the quota, and refused");
	CHECK(v.activity().size() == 1 && v.activity().value(0).endsWith(" -- a peer was turned away"),
	      "the node's recent activity was not listed, its message without the preamble");
	CHECK(v.advertise(1) && !strcmp(last_set, "set setting host net/address 203.0.113.5 4000")
	              && v.status().startsWith("Advertising 203.0.113.5:4000"),
	      "the report picked was not advertised as this host's net/address");
	refuse_address = 1;
	CHECK(!v.advertise(0) && v.status().contains("was refused"), "a refused address was not said so");
	refuse_address = 0;
	CHECK(!v.advertise(7) && v.status().startsWith("Select an address"), "advertising nothing picked was taken");
	{
		QTreeWidget *seen = v.findChild<QTreeWidget *>(QStringLiteral("reach_seen_by"));

		v.show();
		v.resize(300, 600);
		app.processEvents();
		CHECK(seen && seen->isColumnHidden(1), "a phone's width kept who reported each address");
		/* A PIXEL'S 411 DP IS A PHONE (sec 1560): sec 1271's line, not 400. */
		v.resize(500, 600);
		app.processEvents();
		CHECK(seen && seen->isColumnHidden(1), "a 500 px view was not laid out for a phone");
		v.resize(800, 600);
		app.processEvents();
		CHECK(seen && !seen->isColumnHidden(1), "a desktop's width hid who reported each address");
		CHECK(seen && seen->header()->sectionResizeMode(0) == QHeaderView::ResizeToContents,
		      "an address was cut to its column's default width");
		v.hide();
	}
	CHECK(v.relay() == "This host relays for others, up to 1.0 MB a device an hour; 1 using it now.",
	      "the relay's quota and users were not said");
	CHECK(v.keeping_up() == "Keeping up: syncing takes 34% of each round.",
	      "keeping up was not said with its share of a round");
	behind = 1;
	CHECK(v.refresh() && v.keeping_up().startsWith("Not keeping up (112% of each round): more is waiting")
	              && v.keeping_up().endsWith(" Growing: peers 40 (mean 30)."),
	      "falling behind was not said with fuzznet's advice and the queue that grows");
	behind = 0;
	CHECK(v.ask_outside() && v.status().contains("Asked 3 hosts"), "asking again outside was not said");
	CHECK(v.look_here() && v.status().contains("Asked on this network"), "looking here was not said");

	alone = 1;
	CHECK(v.refresh() && v.outside().contains("nothing confirms it") && !v.outside().contains("disagree"),
	      "a single report was said as agreed, or as a disagreement");
	/* PEERS DISAGREEING, sec 1228: said, with what helps. */
	alone = 2;
	CHECK(v.refresh() && v.outside().contains("Peers disagree") && v.outside().contains("relay helps"),
	      "two peers seeing this host at two addresses were not said to disagree");
	alone = 1;

	/* A REFRESH KEEPS THE PERSON'S PLACE, sec 1225: the answer to Look on
	 * this network stays through a refresh; the report chosen stays chosen,
	 * found by address and reporter, and Advertise stays pressable. */
	CHECK(v.refresh() && v.status().contains("Asked on this network"),
	      "a refresh wiped the answer to the person's own press");
	alone = 0;
	{
		auto *seen = v.findChild<QTreeWidget *>(QStringLiteral("reach_seen_by"));
		auto *advertise = v.findChild<QPushButton *>(QStringLiteral("reach_advertise"));

		CHECK(v.refresh() && seen->topLevelItemCount() == 2, "fixture: two reports");
		seen->setCurrentItem(seen->topLevelItem(1));
		CHECK(v.refresh() && seen->currentItem() == seen->topLevelItem(1) && seen->currentItem()->isSelected()
		              && seen->currentItem()->text(1).contains("fedcba98") && advertise && advertise->isEnabled(),
		      "a refresh dropped the report chosen, and Advertise with it");
	}

	silent = 1;
	CHECK(!v.refresh() && v.status() == "The node did not answer.", "a silent node was not said so");
	/* AND A FAILED REFRESH'S WORDS GO WHEN ONE SUCCEEDS. */
	silent = 0;
	CHECK(v.refresh() && v.status().isEmpty(), "a refresh that worked left the last one's failure said");

	/* NO WIDER THAN A 320 px SCREEN, sec 1503: a phone's cover screen. */
	CHECK(v.minimumSizeHint().width() <= 320, "the view is wider than a 320 px cover screen");
	CHECK(0, "deliberate");
	failures--;
	/* RELAYING AS A TICK (sec 1705): as the node says it; off and on each
	 * written -- off was a clear, which follows a default a product's profile
	 * may make on, and came back on after an update (sec 2117) -- and each
	 * said by the relay's own line. */
	CHECK(v.refresh() && v.relaying(), "the tick did not show the relay on as the node said it");
	CHECK(v.choose_relaying(false) && !strcmp(relay_said, "set setting host relay/enabled off") && !v.relaying()
	              && v.relay() == "This host does not relay for others.",
	      "relaying off was not written as off, or not said");
	CHECK(v.choose_relaying(true) && !strcmp(relay_said, "set setting host relay/enabled on") && v.relaying()
	              && v.relay().startsWith("This host relays for others"),
	      "relaying on was not written, or not said");
	CHECK(v.minimumSizeHint().width() <= 320, "the tick made the view wider than a 320 px screen");
	/* HOW MUCH EACH DEVICE MAY PASS, sec 1727: a chooser beside the tick,
	 * the default first and chosen; a choice set for this host, Default
	 * cleared rather than written; a value set elsewhere shown as itself;
	 * the row gone with the relay off. */
	{
		auto *row = v.findChild<QWidget *>(QStringLiteral("reach_allowance_row"));

		CHECK(row && !row->isHidden(), "the allowance was not offered with the relay on");
		CHECK(v.allowance_choices()
		                      == QStringList({ "Default (100 MB)", "10 MB", "100 MB", "1 GB", "10 GB", "No limit" })
		              && v.allowance_chosen() == 0,
		      "the allowances offered, or the default chosen, were not as the host holds them");
		CHECK(v.choose_allowance(3) && !strcmp(relay_said, "set setting host relay/quota 1073741824")
		              && v.allowance_chosen() == 3
		              && v.relay_said() == "Each device may pass 1 GB through this host an hour now.",
		      "1 GB was not set for this host, chosen and said");
		CHECK(v.choose_allowance(5) && !strcmp(relay_said, "set setting host relay/quota 0")
		              && v.allowance_chosen() == 5
		              && v.relay_said() == "Each device may pass as much as it likes through this host now.",
		      "no limit was not set as 0, chosen and said");
		CHECK(v.choose_allowance(0) && !strcmp(relay_said, "remove setting host relay/quota") && !quota[0]
		              && v.allowance_chosen() == 0,
		      "the default chosen again was written, not cleared");
		snprintf(quota, sizeof quota, "5242880");
		CHECK(v.refresh() && v.allowance_choices().last() == "5 MB" && v.allowance_chosen() == 6,
		      "5 MB set elsewhere was not shown as itself and chosen");
		quota[0] = '\0';
		/* NOT REFILLED UNDER A PERSON CHOOSING, sec 1735: the host's poll
		 * refreshes while the list is open, and the list stays open on
		 * the item pointed at. */
		{
			auto *combo = v.findChild<QComboBox *>(QStringLiteral("reach_allowance"));

			v.resize(320, 1200);
			v.show();
			app.processEvents();
			if (combo) {
				combo->showPopup();
				app.processEvents();
				combo->view()->setCurrentIndex(combo->model()->index(2, 0));
			}
			const bool open = combo && combo->view()->isVisible();
			snprintf(quota, sizeof quota, "1073741824");
			CHECK(open && v.refresh() && combo->view()->isVisible() && combo->view()->currentIndex().row() == 2,
			      "a refresh closed the open list, or moved what it pointed at");
			if (combo)
				combo->hidePopup();
			quota[0] = '\0';
			CHECK(v.refresh() && combo && combo->currentIndex() == 0, "once closed, the list was not read again");
			v.hide();
		}
		CHECK(v.minimumSizeHint().width() <= 320, "the allowance made the view wider than a 320 px screen");
		/* THE ANSWER UNDER ITS ROW, above the peers' table, not at the foot. */
		{
			auto *said = v.findChild<QWidget *>(QStringLiteral("reach_relay_said"));
			auto *peers = v.findChild<QWidget *>(QStringLiteral("reach_relayed"));

			v.resize(320, 1200);
			v.show();
			app.processEvents();
			CHECK(said && peers && row && said->y() > row->y() && said->y() < peers->y(),
			      "the relay's answer was not under its row, above the peers");
			v.hide();
		}
		/* AT A PHONE'S FONT SCALE 1.5, 412 px wide, nothing scrolls sideways
		 * (fuzzypickles' walk). */
		{
			QStringList wide;
			const int width = fzn_test_width_at_scale(&v, 1.5, 412, &wide);

			CHECK(width <= 412, "at font scale 1.5 the view is wider than a 412 px phone");
			if (width > 412)
				fprintf(stderr, "  %d px; alone wider: %s\n", width, qPrintable(wide.join(QStringLiteral(", "))));
		}
		fzn_test_shot(&v, "reach_view");
		CHECK(v.choose_relaying(false) && row && row->isHidden() && v.relay_said().isEmpty(),
		      "the allowance, or its answer, stayed with the relay off");
		CHECK(v.choose_relaying(true), "fixture: relaying on again");
	}
	if (failures) {
		fprintf(stderr, "gui reach_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui reach_view_test: all %d checks passed\n", checks);
	return 0;
}
