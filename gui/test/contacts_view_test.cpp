/*
 * contacts_view_test -- contacts and pairing requests on a widget, sec 1107,
 * against a scripted node behind the ask callback: both lists (a contact in
 * a state shown with it, one in a state unknown here left out, sec 1118), a request's
 * proposed name shown beside its key and offered as the local name, approve
 * and reject, rename by key, remove by name, a name already held refused in
 * the client's words (not as a silent node), and a node that does not answer.
 */

#include "../blocked_people.h"
#include "../contacts_view.h"
#include "../group_join_view.h"
#include "../qr_view.h"
#include "../contrast.h"
#include "../allow_way.h"
#include "../camera_feed.h"
#include "../check_view.h"
#include "font_scale.h"
#include "shot.h"
#include "picture_node.h"
#include "../qr_frame.h"
extern "C" {
#include "../../net/own_address.h"
}
extern "C" {
#include "../../qr/qr.h"
}

#include <QFile>
#include <QLabel>
#include <QTemporaryDir>
#include <QMouseEvent>
#include <QHeaderView>
#include <QApplication>
#include <QElapsedTimer>
#include <QImage>
#include <QPushButton>
#include <QStyledItemDelegate>
#include <QTableWidget>
#include <QLineEdit>

#include <algorithm>
#include <stdio.h>
#include <string.h>

static int unnamed_request;
/* TWO REQUESTS, NEITHER NAMED (sec 2025). */
static int two_unnamed;
/* The request's device on its card's word (sec 2009), or a node from before that says
 * nothing of it. */
static int on_word_request, whose_unsaid, knows_request;
static int checks, failures;

#define CHECK(cond, what)                                                                       \
	do {                                                                                    \
		checks++;                                                                       \
		if (!(cond)) {                                                                  \
			failures++;                                                             \
			fprintf(stderr, "  FAIL contacts_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                               \
	} while (0)

#define BOB "b0b0000000000000000000000000000000000000000000000000000000000001"
#define EVE "e7e0000000000000000000000000000000000000000000000000000000000002"
#define DAN "da40000000000000000000000000000000000000000000000000000000000003"
#define CAL "ca10000000000000000000000000000000000000000000000000000000000004"
#define ZED "2ed0000000000000000000000000000000000000000000000000000000000005"
#define DEE "dee0000000000000000000000000000000000000000000000000000000000006"
#define FOX "f0c0000000000000000000000000000000000000000000000000000000000007"

/* A REAL CARD, `get card ada` of a fuzznetd of 2026-11-26 (sec 1484): its
 * shape is what the view reads; its signature is the node's to check. */
/* How many contacts were asked for (sec 1559). */
static int contact_adds, nobody_asks;

/* A CODE AS A CAMERA WOULD SEE IT, drawn by this tree's encoder, as the
 * devices test draws one (sec 1559). */
static QImage drawn(const char *text, int scale)
{
	static uint8_t modules[177u * 177u];
	size_t size = 0;

	if (fzn_qr_encode(text, strlen(text), FZN_QR_LEVEL_M, modules, sizeof(modules), &size) != FZN_QR_OK)
		return QImage();
	int side = (int)(size + 2u * FZN_QR_QUIET) * scale;
	QImage img(side, side, QImage::Format_RGB32);
	img.fill(Qt::white);
	for (size_t y = 0; y < size; y++)
		for (size_t x = 0; x < size; x++)
			if (modules[y * size + x])
				for (int dy = 0; dy < scale; dy++)
					for (int dx = 0; dx < scale; dx++)
						img.setPixel((int)(x + FZN_QR_QUIET) * scale + dx,
						             (int)(y + FZN_QR_QUIET) * scale + dy, 0xff000000u);
	return img;
}

static const char ADA_CARD[] =
        "FZC1:AGKABOAB5RTAQKIVKUKS5DNW2F3EPQ3CRYRAE62BBN4G27PMAGNMWCD3ZG6ADBHMMYECSFKVCUXI3NWROZD4GYUOEIBHWQILPBWX33ABTLFQQ66JXRMNXJL334Q7JRLBB7LHXQTYC3G2RVJ2HDHUP4DM4M6WIPHY2L7HIAAAAAAGWCEPJGQ6YTQCYILIFBWOA66"
        "DZFW5THTYQUVRSTO7LZTLYD4E5NPNVOETSPKNOLOFWNBX2TZYA6ZPAYDWSPPXZQGF2EMLSQ6WIL5WXRHFN3AOBEYTENZOGAXDALRRUYIAAAADMFSGCAAAAAAAAAAAAACHWM4M336JJFCEDWS3PT4PN2YOAIX2T7L6CQAABMHQCITSLJ2T3APVPAVFMCHC2U4VQRUXGL5LCAZLPEUGQI7XZK2B26L7GP64DBYF";

static int silent;
/* No peer has reported this host yet (sec 1561). */
static int no_peers;
/* This host has no address yet; one is set (sec 1539). */
static int no_address;
/* The address set is one this machine has not: it moved (sec 2208). */
static int address_left;
/* Alice has answered the request to her (sec 2208). */
static int said_yes;
/* And until when she may: over, by default not (sec 2337). */
static const char *alice_until = "4102444800";
/* Bob is no contact any more. */
static int bob_gone;
static char address_set[160];
static int checks_old;
static int check_refused;
static char last[160];
/* The name given of this user with the last card asked by. */
static char asked_as[64];
/* A SHARE HELD ON THIS DEVICE ALONE, `ok host` (sec 2028). */
static int share_host_only;
static const char *write_reply = "ok";

#define PHOTO "5150000000000000000000000000000000000000000000000000000000000001"
#define UNNAMED "7777aaaa00000000000000000000000000000000000000000000000000000002"

/* A CONTACT LISTED BEFORE THE FIVE, " NAME,KEY" or empty (sec 1989). */
static char aaron[96];

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (silent)
		return 0;
	/* WHAT BOB MAY FETCH, sec 1504: two files, one the catalogue names. */
	if (!strcmp(line, "get file shared " BOB " 0"))
		return (size_t)snprintf(reply, cap, "ok 2 0 %s %s\n", PHOTO, UNNAMED);
	if (!strcmp(line, "list catalog " PHOTO " 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 " PHOTO ",name,photo.jpg,aaaa000000000000\n");
	if (!strcmp(line, "get identity"))
		return (size_t)snprintf(reply, cap, "ok %064d %064d\n", 0, 0);
	if (!strcmp(line, "get catalog " PHOTO))
		return (size_t)snprintf(reply, cap, "ok 1 aaaa000000000000\n");
	if (!strcmp(line, "get file " PHOTO))
		return (size_t)snprintf(reply, cap, "ok 1 1 2048 whole private 0\n");
	/* A SHARE ASKED OR STOPPED (sec 1557). */
	if (!strncmp(line, "grant stream location ", 22) || !strncmp(line, "revoke stream location ", 23)) {
		snprintf(last, sizeof last, "%s", line);
		return (size_t)snprintf(reply, cap, share_host_only ? "ok host\n" : "ok\n");
	}
	/* BOB SEES THIS USER'S LOCATION, to about 1 km (sec 1556). */
	if (!strcmp(line, "list stream location granted 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 bob,1\n");
	/* CAROL'S A KEY the node has no contact for; ALICE is checked, sec 1873. */
	if (!strcmp(line, "list contact-check 0"))
		return checks_old ? (size_t)snprintf(reply, cap, "unsupported\n")
		                  : (size_t)snprintf(reply, cap, "ok 0 1 0 da40%060d,1797000000\n", 3);
	/* THE ONE WHOSE SCREEN WAS READ, sec 2410. */
	if (!strncmp(line, "set contact-check ", 18)) {
		snprintf(last, sizeof last, "%s", line);
		return check_refused ? (size_t)snprintf(reply, cap, "error no such contact\n")
		                     : (size_t)snprintf(reply, cap, "ok 012345678901234567890123456789012345678901234567890123456789 1797000000\n");
	}
	if (!strncmp(line, "get contact-check ", 18))
		return (size_t)snprintf(reply, cap, "ok 0123456789012345678901234567890123456789012345678901234567%s\n",
		                        strncmp(line + 18, "da40", 4) ? "89 0" : "11 1797000000");
	if (bob_gone && !strcmp(line, "list contact 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 alice,%s\n", DAN);
	if (!strcmp(line, "list contact 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok %d 0%s bob,%s alice,%s carol,%s,suspended zed,%s,later dee,%s,retired\n",
		                        aaron[0] ? 6 : 5, aaron, BOB, DAN, CAL, ZED, DEE);
	if (!strcmp(line, "get card"))
		return no_address ? (size_t)snprintf(reply, cap,
		                                     "error no card: this host has no address and its estate no manifest entry\n")
		                  : (size_t)snprintf(reply, cap, "ok %s\n", ADA_CARD);
	/* WHO THIS HOST IS AND ITS PEER PORT, 4600 (sec 1561). */
	if (!strcmp(line, "get identity"))
		return (size_t)snprintf(reply, cap, "ok %064d %064d\n", 7, 8);
	if (!strcmp(line, "get setting host host/name"))
		return (size_t)snprintf(reply, cap, "ok host ada\n");
	if (!strcmp(line, "list capability"))
		return (size_t)snprintf(reply, cap, "ok 0\n");
	if (!strcmp(line, "get message owed"))
		return (size_t)snprintf(reply, cap, "ok 0 0 0\n");
	if (!strcmp(line, "get node"))
		return (size_t)snprintf(reply, cap, "ok udp 4600 started 1\n");
	/* WHERE TWO PEERS SEE THIS HOST (sec 1539), or nobody yet (sec 1561). */
	if (!strcmp(line, "get address") && no_peers)
		return (size_t)snprintf(reply, cap, "ok 0 0\n");
	if (!strcmp(line, "get address"))
		return (size_t)snprintf(reply, cap, "ok 2 1 0123456789abcdef,203.0.113.5,4000,1700000000 "
		                                    "fedcba9876543210,198.51.100.7,4100,1700000100\n");
	if (!strcmp(line, "get schema net/address"))
		return (size_t)snprintf(reply, cap, "ok net/address,address,host,0,253,-,-,advertised,where\n");
	if (!strncmp(line, "set setting ", 12) && strstr(line, "net")) {
		snprintf(address_set, sizeof address_set, "%s", line);
		no_address = address_left = 0;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (address_left && !strncmp(line, "get setting ", 12) && strstr(line, "net/address"))
		return (size_t)snprintf(reply, cap, "ok %s10.255.255.254%%204000\n", strstr(line, " here ") ? "host root " : "root ");
	if (!strncmp(line, "add contact ", 12) && no_address)
		return (size_t)snprintf(reply, cap, "error no card: this host has no address and its estate no manifest entry; "
		                                    "nothing was added\n");
	if (!strncmp(line, "add contact ", 12)) {
		const char *as = strstr(line, " as ");

		contact_adds++;
		snprintf(asked_as, sizeof asked_as, "%s", as ? as + 4 : "");
		snprintf(last, sizeof last, "%s", line);
		return (size_t)snprintf(reply, cap, "ok %s\n", ZED);
	}
	/* ALICE WAS ASKED AND HAS NOT ANSWERED (fuzzypickles' Android walk,
	 * item 5). */
	if (!strcmp(line, "list asked 0") && said_yes)
		return (size_t)snprintf(reply, cap, "ok 0\n");
	if (!strcmp(line, "list asked 0"))
		return (size_t)snprintf(reply, cap, "ok 1 %s,%s\n", DAN, alice_until);
	if (two_unnamed && !strcmp(line, "list request 0"))
		return (size_t)snprintf(reply, cap, "ok 2 %s,,1700000000,10.0.0.9:48080,theirs %s,,1700000000,10.0.0.8:48080,theirs\n",
		                        EVE, FOX);
	if (!strcmp(line, "list request 0"))
		return nobody_asks ? (size_t)snprintf(reply, cap, "ok 0\n")
		                   : (size_t)snprintf(reply, cap, "ok 1 %s,%s,1700000000,10.0.0.9:48080%s%s\n", EVE,
		                                      unnamed_request ? "" : "eve",
		                                      whose_unsaid ? "" : on_word_request ? ",word" : ",theirs",
		                                      knows_request ? ",knows" : "");
	/* A READ THIS FAKE DOES NOT ANSWER is refused, and not taken for the
	 * last act the checks look for (sec 1504's reads on choosing). */
	if (!strncmp(line, "get ", 4) || !strncmp(line, "list ", 5))
		return (size_t)snprintf(reply, cap, "error no such thing\n");
	snprintf(last, sizeof last, "%s", line);
	return (size_t)snprintf(reply, cap, "%s\n", write_reply);
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_contacts_view v(node, nullptr);

	CHECK(v.refresh() && v.contacts() == QStringList({ "bob b0b0000000000000", "alice da40000000000000 (Asked; waiting for them to answer)",
	                                                   "carol ca10000000000000 (Removed on another of your hosts)",
	                                                   "dee dee0000000000000 (Removed for good)" })
	              && v.requests() == QStringList({ "eve e7e0000000000000" }),
	      "the contacts and the request were not listed with their keys and states");

	/* A REQUEST: its proposed name offered, approved under the person's. */
	v.select_request(0);
	CHECK(v.name() == "eve", "the proposed name was not offered as the local name");
	/* BEFORE APPROVING (sec 1546): how long ago, from where, and the whole
	 * key in groups of four. */
	CHECK(v.request_detail(0).startsWith("Asked ") && v.request_detail(0).contains("days ago from 10.0.0.9:48080")
	              && v.request_detail(0).contains(". Their key: ")
	              && v.request_detail(0).count(QLatin1Char(' ')) >= 16 && v.status() == v.request_detail(0),
	      "a request chosen did not say its age, address and whole key");
	/* WHAT IS BEING TYPED SURVIVES A POLL (sec 1515). */
	v.set_name("eve_fr");
	CHECK(v.refresh() && v.name() == "eve_fr", "a refresh wiped the name being typed");
	/* REMOVE ASKED BY PRESSING AGAIN (sec 1515): the first press removes
	 * nobody. */
	{
		QPushButton *remove_button = nullptr;
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Remove")
				remove_button = b;
		/* BY THE KEY, sec 2162, as a host knows a contact. */
		{
			QTableWidget *table = nullptr;

			for (QTableWidget *t : v.findChildren<QTableWidget *>())
				if (t->rowCount() == v.contacts().size() && t->columnCount() == 3)
					table = t;
			CHECK(table && v.select_key(QByteArray::fromHex(CAL)) && table->item(table->currentRow(), 0)->text() == "carol",
			      "a contact was not chosen by the key");
			const int was = table ? table->currentRow() : 0;
			CHECK(!v.select_key(QByteArray(32, 'z')) && !v.select_key(QByteArray()) && table && table->currentRow() == was,
			      "a key no contact has chose one, or let the chosen one go");
		}
		v.select_contact(1);
		last[0] = '\0';
		if (remove_button)
			remove_button->click();
		CHECK(remove_button && !last[0] && v.status().startsWith("Press Remove again") && v.status().contains("add them back"),
		      "Remove acted on the first press, or did not say to press again");
		v.select_request(0);
	}
	/* NAMED FIRST, AND ENTER APPROVES (sec 1553). */
	{
		QPushButton *approve_button = nullptr;
		QLineEdit *name_box = nullptr;
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Approve")
				approve_button = b;
		for (QLineEdit *e : v.findChildren<QLineEdit *>())
			if (e->text() == v.name())
				name_box = e;
		v.set_name("");
		const bool off = approve_button && !approve_button->isEnabled();
		v.set_name("eve");
		CHECK(off && approve_button->isEnabled(), "Approve was offered with no name, or not with one");
		v.name_allowed([](const QString &) { return QStringLiteral("stopped here"); });
		QStringList logged;
		v.on_log([&logged](const QString &line) { logged << line; });
		if (name_box)
			name_box->returnPressed();
		v.name_allowed(nullptr);
		v.on_log(nullptr);
		CHECK(name_box && v.status() == "stopped here", "Enter in the name did not approve the request chosen");
		CHECK(logged == QStringList({ "stopped here" }), "a refusal was not told the host's log (sec 1553)");
	}
	/* A REQUEST THAT GIVES NO NAME: Approve waits, and the line says why
	 * (fuzzypickles' walk: off without a word). */
	{
		QPushButton *approve_button = nullptr;
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Approve")
				approve_button = b;
		unnamed_request = 1;
		v.select_contact(1);
		CHECK(v.refresh(), "fixture: a request with no name");
		v.select_request(0);
		CHECK(approve_button && !approve_button->isEnabled() && v.name().isEmpty()
		              && v.status().endsWith("Their request gives no name: type one in Name, and Approve."),
		      "a request with no name left Approve off without a word");
		/* AND SAID BESIDE IT, sec 2016: a line under Approve and its
		 * tooltip, not only the status at the view's foot. */
		{
			QLabel *why = nullptr;
			for (QLabel *l : v.findChildren<QLabel *>())
				if (l->accessibleName() == "Why Approve waits")
					why = l;
			const QString said = "Their request gives no name: type one in Name to approve them.";
			CHECK(why && approve_button && why->text() == said && why->isVisibleTo(&v)
			              && approve_button->toolTip() == said
			              && why->parentWidget() == approve_button->parentWidget(),
			      "why Approve waits was not said beside it, and as its tooltip");
			v.set_name("eve");
			CHECK(approve_button && approve_button->isEnabled() && why && !why->isVisibleTo(&v)
			              && approve_button->toolTip().isEmpty(),
			      "a name typed did not let Approve on, or its reason stayed");
			v.set_name("");
			CHECK(why && why->isVisibleTo(&v) && why->text() == said, "a name cleared again did not say why Approve waits");
			v.set_name("eve");
		}
		unnamed_request = 0;
		v.select_contact(1);
		CHECK(v.refresh(), "fixture: the request named again");
		v.select_request(0);
	}
	/* ITS DEVICE ON ITS CARD'S WORD, sec 2009: said beside the request and on choosing it,
	 * and nothing said of one shown to be theirs, or by a node that does not say. */
	{
		CHECK(!v.requests().join(" ").contains("not yet shown") && !v.request_detail(0).contains("not yet shown"),
		      "a request whose device is shown to be theirs was said not to be");
		on_word_request = 1;
		v.select_contact(1);
		CHECK(v.refresh() && v.requests() == QStringList({ "eve e7e0000000000000 (not yet shown to be theirs)" }),
		      "a request on its card's word was not said so beside it");
		v.select_request(0);
		CHECK(v.request_detail(0).contains("from 10.0.0.9:48080.")
		              && v.request_detail(0).contains("not yet shown to be theirs")
		              && v.status() == v.request_detail(0),
		      "a request on its card's word chosen did not say so, or lost where it came from");
		QTableWidget *table = nullptr;
		for (QTableWidget *t : v.findChildren<QTableWidget *>())
			if (t->accessibleName() == "Waiting to become contacts")
				table = t;
		CHECK(table && table->item(0, 2) && table->item(0, 2)->text() == "10.0.0.9:48080 -- not yet shown to be theirs",
		      "the requests window did not say beside the request that its device is not yet shown to be theirs");
		on_word_request = 0;
		/* AND ONE WHO SAYS THEY ARE A CONTACT ALREADY, sec 2192: said as their word, with how it can
		 * be, and approved no sooner. */
		CHECK(!v.request_detail(0).contains("contacts already"), "a request that says nothing of it was said to");
		knows_request = 1;
		v.select_contact(1);
		CHECK(v.refresh() && v.requests() == QStringList({ "eve e7e0000000000000 (says they know you)" }),
		      "a request of somebody who says they are a contact was not said so beside it");
		v.select_request(0);
		CHECK(v.request_detail(0).contains("They say that you are contacts already")
		              && v.request_detail(0).contains("Nothing here shows it") && v.request_detail(0).contains("from 10.0.0.9:48080."),
		      "a request of somebody who says they are a contact, chosen, did not say what that is worth");
		knows_request = 0;
		whose_unsaid = 1;
		v.select_contact(1);
		CHECK(v.refresh() && v.requests() == QStringList({ "eve e7e0000000000000" }),
		      "a node from before, saying nothing of it, was read as a device on its word");
		whose_unsaid = 0;
		v.select_contact(1);
		CHECK(v.refresh(), "fixture: the request as before");
		v.select_request(0);
	}
	/* A HOST'S RULE FOR NAMES (sec 1550): refused in the host's words,
	 * nothing asked of the node; lifted, the same approve goes ahead. */
	v.name_allowed([](const QString &name) {
		return name == "family" ? QStringLiteral("family is a group's name here.") : QString();
	});
	v.set_name("family");
	last[0] = '\0';
	CHECK(!v.approve() && !last[0] && v.status() == "family is a group's name here.",
	      "a name the host refuses was approved, or the refusal not said");
	v.name_allowed(nullptr);
	v.set_name("eve_from_work");
	CHECK(v.approve() && !strcmp(last, "grant request " EVE " eve_from_work"),
	      "a request was not approved under the name chosen");

	/* A NAME ALREADY HELD: the client refuses before asking, in its words. */
	v.select_request(0);
	v.set_name("bob");
	last[0] = '\0';
	CHECK(!v.approve() && !last[0] && v.status().contains("already have a contact of that name"),
	      "a name already held was asked of the node, or read as a silent node");

	/* NO NAME: nothing asked, and said why. */
	v.select_request(0);
	v.set_name("");
	last[0] = '\0';
	CHECK(!v.approve() && !last[0] && v.status().contains("name first"),
	      "a request was approved under no name");

	v.select_request(0);
	CHECK(v.reject() && !strcmp(last, "remove request " EVE), "a request was not rejected by its key");

	/* WHAT A FIRST PRESS ARMS IS THE ROW's, sec 2025: Remove asked about
	 * the name typed and removed the row's; two requests giving no name
	 * shared one arming, so Reject pressed on one turned away the other at
	 * one press. */
	{
		QPushButton *remove_button = nullptr, *reject_button = nullptr;
		for (QPushButton *b : v.findChildren<QPushButton *>()) {
			if (b->text() == "Remove")
				remove_button = b;
			if (b->text() == "Reject")
				reject_button = b;
		}
		v.select_contact(0);
		v.set_name("robert");
		last[0] = '\0';
		if (remove_button)
			remove_button->click();
		CHECK(remove_button && !last[0] && v.status().startsWith("Press Remove again to remove bob as a contact"),
		      "Remove asked about the name typed, not the contact it removes");
		v.select_contact(1);
		v.select_contact(0);
		two_unnamed = 1;
		CHECK(v.refresh() && v.requests().size() == 2, "fixture: two requests giving no name");
		v.select_request(0);
		if (reject_button)
			reject_button->click();
		CHECK(reject_button && !last[0], "fixture: the first press on the first request turned it away");
		v.select_request(1);
		if (reject_button)
			reject_button->click();
		CHECK(!last[0] && v.status().startsWith("Press Reject again"),
		      "Reject armed on one request with no name turned away another at one press");
		if (reject_button)
			reject_button->click();
		CHECK(!strcmp(last, "remove request " FOX), "the second press did not turn away the request it asked about");
		two_unnamed = 0;
		CHECK(v.refresh(), "fixture: the requests as before");
	}

	/* A FINGER DOWN ON ALICE, and a contact added above her meanwhile:
	 * the table waits for it to be let go, so the row let go of is the
	 * one pressed (sec 1989). */
	{
		QTableWidget *t = nullptr;

		for (QTableWidget *w : v.findChildren<QTableWidget *>())
			if (w->horizontalHeaderItem(0) && w->horizontalHeaderItem(0)->text() == "Contact")
				t = w;
		const int rows = t ? t->rowCount() : 0;
		v.show();
		app.processEvents();
		CHECK(t && t->item(1, 0) && t->item(1, 0)->text() == "alice", "fixture: alice second");
		if (t) {
			const QPoint on = t->visualItemRect(t->item(1, 0)).center();
			const auto under = [t, &on]() {
				QTableWidgetItem *at = t->itemAt(on);
				return at && t->item(at->row(), 0) ? t->item(at->row(), 0)->text() : QString();
			};
			QMouseEvent press(QEvent::MouseButtonPress, on, t->viewport()->mapToGlobal(on), Qt::LeftButton,
			                  Qt::LeftButton, Qt::NoModifier);
			QCoreApplication::sendEvent(t->viewport(), &press);
			snprintf(aaron, sizeof aaron, " aaron,%064d", 9);
			(void)v.refresh();
			CHECK(under() == "alice" && t->rowCount() == rows,
			      "a refresh under a finger held on the contacts moved another contact under it");
			QMouseEvent release(QEvent::MouseButtonRelease, on, t->viewport()->mapToGlobal(on), Qt::LeftButton,
			                    Qt::NoButton, Qt::NoModifier);
			QCoreApplication::sendEvent(t->viewport(), &release);
			/* AS SOON AS IT IS LET GO, by qtkit_refill, which looks every 50 ms
			 * (sec 2045). */
			QElapsedTimer waited;
			waited.start();
			do
				QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
			while (t->rowCount() == rows && waited.elapsed() < 2000);
			CHECK(t->rowCount() == rows + 1 && t->currentRow() == 2 && v.name() == "alice",
			      "once the finger was let go, the contacts held for it were not read, or alice was lost");
		}
		aaron[0] = '\0';
		(void)v.refresh();
		v.hide();
	}

	/* A CONTACT: renamed by key, removed by name. */
	v.select_contact(0);
	CHECK(v.name() == "bob", "a contact chosen did not offer its name");
	const auto shared_read = [&v]() {
		QElapsedTimer t;

		t.start();
		while (v.reading_shared() && t.elapsed() < 30000)
			QCoreApplication::processEvents(QEventLoop::WaitForMoreEvents, 20);
		return !v.reading_shared();
	};
	CHECK(shared_read() && v.shared() == "bob may fetch 2 files from this host: photo.jpg, 7777aaaa.",
	      "what a contact may fetch was not said, by name");
	/* READ ASIDE, sec 2202: what was said stands while it is read again, and
	 * an answer about another than the one chosen by then is not said. */
	CHECK(v.refresh() && v.reading_shared() && v.shared().startsWith("bob may fetch 2") && shared_read()
	              && v.shared().startsWith("bob may fetch 2"),
	      "a refresh took away what a contact may fetch, or did not read it aside");
	v.select_contact(1);
	CHECK(v.shared().isEmpty() && shared_read(), "what one contact may fetch stood under another");
	v.select_contact(0);
	v.select_contact(1);
	CHECK(shared_read() && !v.shared().contains("bob"), "what bob may fetch was said with dan chosen");
	v.select_contact(0);
	(void)shared_read();
	v.set_name("robert");
	CHECK(v.rename() && !strcmp(last, "add contact robert " BOB), "a rename was not asked by key");
	v.select_contact(1);
	CHECK(v.remove() && !strcmp(last, ("remove contact " + QByteArray(DAN)).constData()), "a contact was not removed by its key");

	/* A CONTACT IN A STATE, sec 1118: removed on another host, added back
	 * by its key under its name; removed for good, nothing asked. */
	v.select_contact(2);
	CHECK(v.name() == "carol" && v.rename() && !strcmp(last, "add contact carol " CAL)
	              && v.status() == "carol is a contact again.",
	      "a suspended contact was not added back by its key");
	v.select_contact(3);
	last[0] = '\0';
	CHECK(!v.rename() && !last[0] && v.status().contains("for good"),
	      "a contact removed for good was asked to be added back");

	/* A REFUSAL IN THE NODE'S WORDS. */
	write_reply = "denied only the user's own hosts may change contacts";
	v.select_contact(0);
	CHECK(!v.remove() && v.status() == "only the user's own hosts may change contacts",
	      "a refusal was not said in the node's words");

	/* MAKING A CONTACT, sec 1484: this host's card read back; another's
	 * added under the name it offers, or the one typed; a name held
	 * refused before asking; text that is no card refused. */
	CHECK(v.my_card() == QString::fromLatin1(ADA_CARD), "this host's card was not read");
	/* WHO A CONTACT IS, AND WHAT IT SEES OF YOU (sec 1556). */
	/* IS IT REALLY THEM (sec 1873): for a contact chosen, opened and closed, and following the choice. */
	v.select_contact(0);
	CHECK(v.check()->isHidden() && v.open_check(true) && !v.check()->isHidden() && v.check()->number().endsWith("56789") && !v.check()->checked_s(),
	      "the number to compare did not open");
	v.select_contact(1);
	CHECK(v.check()->number().endsWith("56711") && v.check()->checked_s() && v.contact_detail(1).contains(" Checked on 2026-12-1"),
	      "another contact chosen has the last one's number, or is not said to be checked");
	v.select_contact(-1);
	CHECK(v.check()->isHidden() && v.check()->number().isEmpty(), "nobody chosen has a number");
	checks_old = 1;
	CHECK(v.refresh() && !v.contact_detail(1).contains("Checked"), "a node of before the number broke the list");
	CHECK(v.contact_detail(0).contains(". Their key: ") && v.contact_detail(0).endsWith("bob sees your location to about 1 km.")
	              && v.contact_detail(1).endsWith("alice does not see your location."),
	      "a contact chosen did not say its key and whether it sees this user's location");
	/* SHARED FROM THIS PAGE (sec 1557): the grant asked by name and level,
	 * read back after; stopped the same way. */
	v.select_contact(1);
	/* THE REQUESTS ONLY WHEN SOMEBODY ASKS (sec 1800). */
	{
		auto shown = [&v](const char *text) {
			for (QLabel *l : v.findChildren<QLabel *>())
				if (l->text() == QLatin1String(text) && l->isVisibleTo(&v))
					return true;
			return false;
		};
		CHECK(shown("Waiting to become contacts"), "a request waiting was not shown");
		nobody_asks = 1;
		v.refresh();
		CHECK(!shown("Waiting to become contacts"), "with nobody asking, the requests still took the screen");
		nobody_asks = 0;
		v.refresh();
		v.select_contact(1);
	}
	/* WHOSE LOCATION ROW IT IS, named above it (sec 1800). */
	{
		bool named = false;
		for (QLabel *l : v.findChildren<QLabel *>())
			named |= l->text() == QStringLiteral("Your location, for alice:") && l->isVisibleTo(&v);
		CHECK(named, "the location row did not say whom it shares with");
	}
	last[0] = '\0';
	CHECK(v.share_location(2) && !strcmp(last, "grant stream location " DAN " 2")
	              && v.status() == "alice sees your location now, to about 10 km.",
	      "a share from the contacts page was not asked of the node and said");
	last[0] = '\0';
	CHECK(v.stop_sharing() && !strcmp(last, "revoke stream location " DAN)
	              && v.status() == "alice no longer sees your location.",
	      "stopping a share from the contacts page was not asked of the node and said");
	/* ON THIS DEVICE ALONE, sec 2028: the others still serve it, and said so. */
	share_host_only = 1;
	CHECK(v.stop_sharing() && v.status().startsWith("Stopped on this device only: alice still sees your position"),
	      "a share stopped on this device alone was said to be stopped everywhere");
	CHECK(v.share_location(1) && v.status().startsWith("alice sees your position from this device only"),
	      "a share given on this device alone was said to be given from every device");
	share_host_only = 0;
	/* MY CARD AS A CODE (sec 1555): drawn when Copy my card is pressed. */
	{
		QPushButton *copy = nullptr;
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Copy my card")
				copy = b;
		const bool before = v.card_drawn();
		if (copy)
			copy->click();
		CHECK(copy && !before && v.card_drawn(), "my card was not drawn as a code to scan");
	}
	/* NO ADDRESS YET (sec 1539): the card refused, where peers see this
	 * host offered; one chosen is written and the card then shown. */
	no_address = 1;
	{
		/* WHERE PEERS SEE IT FIRST, then this machine's own interfaces on
		 * the node's peer port (sec 1561). */
		const bool refused = v.my_card().isEmpty();
		const QStringList offered = v.card_addresses();
		bool own_on_port = true;
		for (int i = 2; i < offered.size(); i++)
			own_on_port = own_on_port && offered.at(i).endsWith(":4600");
		CHECK(refused && offered.mid(0, 2) == QStringList({ "203.0.113.5:4000", "198.51.100.7:4100" }) && own_on_port
		              && v.status().startsWith("Your card needs where this device is reached"),
		      "a card refused for want of an address did not offer where peers see this host, then its own");
	}
	/* A FRESH HOST (sec 1561): nobody has reported it, so its own
	 * interfaces are offered, or one typed is taken. */
	{
		fzn_iface_addr_t locals[16];
		const size_t own = fzn_local_ipv4_addresses(locals, 16u);
		no_peers = 1;
		const bool refused = v.my_card().isEmpty();
		const QStringList offered = v.card_addresses();
		bool all_own = true;
		for (const QString &a : offered)
			all_own = all_own && a.endsWith(":4600");
		CHECK(refused && (offered.size() > 0) == (own > 0) && all_own
		              && v.status().startsWith("Your card needs where this device is reached"),
		      "a fresh host was not offered its own interfaces on the peer port");
		CHECK(!v.use_typed_address(QStringLiteral("nowhere")) && !v.use_typed_address(QStringLiteral("192.0.2.9:port"))
		              && v.status().contains("HOST:PORT") && no_address,
		      "an address typed without a port was taken");
		CHECK(v.use_typed_address(QStringLiteral(" 192.0.2.9:4600 ")) && strstr(address_set, "192.0.2.9 4600")
		              && !no_address && v.status().startsWith("Your card carries 192.0.2.9:4600"),
		      "an address typed was not written as this host's");
		no_peers = 0;
		no_address = 1;
		(void)v.my_card();
	}
	CHECK(v.use_card_address(1) && strstr(address_set, "198.51.100.7 4100") && !no_address
	              && v.status().startsWith("Your card carries 198.51.100.7:4100") && v.card_addresses().isEmpty(),
	      "an address chosen was not written as this host's, or the card not shown after");
	last[0] = '\0';
	CHECK(v.add_contact(QString::fromLatin1(ADA_CARD), QString()) && !strncmp(last, "add contact ada ", 16)
	              && v.status() == "Asked ada to be a contact; they answer from their requests.",
	      "a card was not added under the name it offers, or not said");
	last[0] = '\0';
	/* A FRIEND'S CARD ADDED ON THE FIRST DAY, sec 2208: refused, as this device has no
	 * address to answer to either, the address is offered here too, and the friend asked
	 * once it is chosen -- by the button, the card theirs and not this user's. */
	{
		QPushButton *use = nullptr;
		const int before = contact_adds;

		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->accessibleName() == "Use this address")
				use = b;
		no_address = 1;
		CHECK(use && !use->isVisibleTo(&v), "an address is asked for with nothing to need one");
		CHECK(!v.add_contact(QString::fromLatin1(ADA_CARD), QStringLiteral("Ada")) && contact_adds == before
		              && use->isVisibleTo(&v) && v.card_addresses().value(0) == "203.0.113.5:4000"
		              && v.status().startsWith("To answer, Ada needs where this device is reached."),
		      "a friend's card refused for want of an address offered none");
		last[0] = '\0';
		use->click();
		CHECK(!no_address && contact_adds == before + 1 && !strncmp(last, "add contact Ada ", 16) && !use->isVisibleTo(&v)
		              && v.status() == "Asked Ada to be a contact; they answer from their requests.",
		      "the address chosen, the friend was not asked");
		/* THE CARDS OF SEVERAL wait for it together. */
		no_address = 1;
		CHECK(v.add_cards(QString::fromLatin1(ADA_CARD) + QLatin1Char(' ') + QString::fromLatin1(ADA_CARD)) == 0
		              && use->isVisibleTo(&v) && contact_adds == before + 1,
		      "several cards refused for want of an address offered none");
		use->click();
		CHECK(contact_adds == before + 3 && v.status().startsWith("Asked all 2 cards"),
		      "the address chosen, not each of the cards was asked");
		/* THE CARD ITSELF drawn too, as its button draws it. */
		no_address = 1;
		CHECK(v.my_card().isEmpty() && use->isVisibleTo(&v), "fixture: the card refused");
		QWidget *qr = nullptr;
		for (QWidget *w : v.findChildren<QWidget *>())
			if (dynamic_cast<fzn_qr_view *>(w))
				qr = w;
		if (qr)
			qr->hide();
		use->click();
		CHECK(qr && v.card_drawn() && qr->isVisibleTo(&v)
		              && v.status().startsWith("Your card carries 203.0.113.5:4000"),
		      "the card made after an address was chosen was not drawn to be scanned");
		/* AND WHERE THIS DEVICE HAS LEFT the address set: said, and the card made again. */
		QPushButton *mine = nullptr;
		fzn_iface_addr_t here[4];
		for (QPushButton *b : v.findChildren<QPushButton *>())
			mine = b->text() == "Copy my card" ? b : mine;
		address_left = fzn_local_ipv4_addresses(here, 4) != 0;
		if (mine && address_left) {
			mine->click();
			CHECK(use->isVisibleTo(&v)
			              && v.status().contains("reached at 10.255.255.254:4000, which is no address of it now."),
			      "a card was copied with an address this device has left, and nothing said so");
			use->click();
			CHECK(!address_left && !use->isVisibleTo(&v) && v.status().startsWith("Your card carries 203.0.113.5:4000"),
			      "the right address chosen, the card was not made again");
		}
		CHECK(mine, "no button copies this user's card");
	}
	/* ALICE SAYS YES, sec 2208: said over the words that she was asked, once. */
	{
		CHECK(v.refresh() && !v.status().contains("said yes"), "an answer nobody gave was said");
		said_yes = 1;
		CHECK(v.refresh() && v.status() == "alice said yes: you are contacts now.", "a request's yes was not said");
		CHECK(v.refresh() && v.status() == "alice said yes: you are contacts now.", "the yes lasted one look");
		said_yes = 0;
		v.refresh();
	}
	/* THE HOST'S BADGE on a contact's row (sec 1561), dimmed when stale. */
	{
		auto *table = v.findChild<QTableWidget *>();
		v.set_badge([](const QString &name, bool *stale) {
			*stale = name == "bob";
			return name == "bob" ? QStringLiteral("near, 2 h ago") : QString();
		});
		v.refresh();
		const QTableWidgetItem *bob = table ? table->item(0, 2) : nullptr;
		CHECK(bob && bob->text() == "near, 2 h ago"
		              && bob->foreground().color() != v.palette().color(QPalette::Text)
		              && fzn_contrast(bob->foreground().color(), v.palette().color(QPalette::Base)) >= FZN_CONTRAST_LEAST
		              && table->item(1, 2)->text() == "Asked; waiting for them to answer",
		      "a contact's badge was not said on its row, dimmed when stale");
		v.set_badge(nullptr);
		v.refresh();
	}
	/* A CARD OFFERED by another program: shown, whose said, nothing sent. */
	{
		const int before = contact_adds;
		const bool read = v.offer_card(QString::fromLatin1(ADA_CARD), QStringLiteral("Shared from Mail."));
		auto *field = v.findChild<QLineEdit *>(QString(), Qt::FindChildrenRecursively);
		bool shown = false;
		for (auto *line : v.findChildren<QLineEdit *>())
			shown |= line->text() == QString::fromLatin1(ADA_CARD) && line->parentWidget()->isVisibleTo(&v);
		CHECK(read && field && shown && contact_adds == before
		              && v.status() == "Shared from Mail. ada's card: press Ask to ask them to be a contact.",
		      "a card offered was not shown filled in and said, or was sent");
		/* THE NAME GIVEN TO ONE PUT AWAY is not given to the next one's. */
		v.set_card_names(QStringLiteral("robin"), QString());
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Cancel" && b->parentWidget()->isVisibleTo(&v))
				b->click();
		CHECK(v.offer_card(QString::fromLatin1(ADA_CARD)) && contact_adds == before, "fixture: offered again");
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Ask" && b->isVisibleTo(&v))
				b->click();
		CHECK(contact_adds == before + 1 && !strncmp(last, "add contact ada ", 16), qPrintable(QString("a card was asked under another's name: ") + last));
		CHECK(!v.offer_card(QStringLiteral("not a card")) && contact_adds == before + 1
		              && v.status() == "That is not a fuzznet card: it begins FZC1:.",
		      "words that are no card were not said so when offered");
	}
	/* SEVERAL CARDS AT ONCE (sec 1559), wrapped as a paste may wrap them:
	 * each asked under the name it offers. */
	{
		const QString two = QString::fromLatin1(ADA_CARD) + QStringLiteral("\n  ") + QString::fromLatin1(ADA_CARD);
		const int before = contact_adds;
		CHECK(v.add_cards(two) == 2 && contact_adds == before + 2 && !strncmp(last, "add contact ada ", 16)
		              && v.status().startsWith("Asked all 2 cards"),
		      "two cards pasted together were not each asked");
	}
	/* A CARD SCANNED (sec 1559): asked once, though the camera sees it again. */
	{
		const int before = contact_adds;
		/* UNDER THE NAME ON IT, though somebody else is chosen and stands in Name, sec 2337. */
		v.select_contact(1);
		const bool read = v.scan_frame(drawn(ADA_CARD, 3));
		const bool again = v.scan_frame(drawn(ADA_CARD, 3));
		if (fzn_qr_frame_reader::built()) {
			CHECK(read && !again && contact_adds == before + 1 && !strncmp(last, "add contact ada ", 16),
			      "a card scanned was not asked once");
			/* FROM THEIR OWN HAND, sec 2410, a person says, and it is not taken for granted. */
			CHECK(v.met_offered() && v.status().contains("held out their own screen"), qPrintable("a card read says " + v.status()));
			fzn_test_shot(&v, "contacts_view_met");
			if (const char *dir = getenv("FZN_SHOT_DIR"); dir && *dir) {
				const QSize was = v.size();
				for (const QSize &size : { QSize(320, 560), QSize(640, 360), QSize(900, 700) }) {
					v.resize(size);
					QApplication::processEvents();
					(void)v.grab().save(QString("%1/met_exact_%2.png").arg(dir).arg(size.width()));
				}
				v.resize(was);
			}
			check_refused = 1;
			CHECK(!v.say_met() && v.met_offered() && v.status().contains("no such contact"), qPrintable("a refusal was said as " + v.status()));
			check_refused = 0;
			CHECK(v.say_met() && !v.met_offered() && !strncmp(last, "set contact-check ", 18) && strlen(last) == 18 + 64 + 4
			              && !strcmp(last + 18 + 64, " yes") && v.status().startsWith("ada is checked: "),
			      qPrintable(QString("they were marked with ") + last + "|" + v.status()));
			CHECK(!v.say_met(), "one is said to be met twice");
			/* NOR OF ONE WHOSE CARD WAS PASTED, just after one was read off a screen. */
			CHECK(!v.scan_frame(drawn("HELLO", 3)) && v.scan_frame(drawn(ADA_CARD, 3)) && v.met_offered(), "fixture: she is scanned once more");
			CHECK(v.add_contact(QString::fromLatin1(ADA_CARD), QString()) && !v.met_offered(), "a card that was pasted offers it");
			/* NOR UNDER WHAT IS SAID OF ANOTHER'S, which could not be asked with. */
			CHECK(!v.scan_frame(drawn("HELLO", 3)) && v.scan_frame(drawn(ADA_CARD, 3)) && v.met_offered(), "fixture: and once more");
			CHECK(!v.add_contact(QStringLiteral("nobody's card"), QString()) && !v.met_offered() && !v.say_met(),
			      "the one before is marked as met under the answer about another's card");
		} else {
			CHECK(!read && !again && contact_adds == before && v.status().contains("cannot read a code"),
			      "a build that cannot scan did not say so");
		}
		CHECK(!v.scan_frame(drawn("HELLO", 3))
		              && v.status().contains(fzn_qr_frame_reader::built() ? "not a card" : "cannot read a code"),
		      "a code that is not a card was not refused, said");
	}
	last[0] = '\0';
	CHECK(!v.add_contact(QString::fromLatin1(ADA_CARD), QStringLiteral("bob")) && !last[0]
	              && v.status().contains("already have a contact of that name"),
	      "a card was asked for under a name already held");
	CHECK(!v.add_contact(QStringLiteral("hello there"), QStringLiteral("x")) && !last[0]
	              && v.status() == "That is not a fuzznet card: it begins FZC1:.",
	      "text that is no card was asked for");
	/* THE CARD ASKED INLINE (sec 1515), no dialog: Add from a card shows a
	 * line under the list, and Ask asks. */
	{
		QPushButton *add = nullptr, *ask = nullptr;
		QLineEdit *card = nullptr;
		for (QPushButton *b : v.findChildren<QPushButton *>()) {
			if (b->text() == "Add from a card")
				add = b;
			if (b->text() == "Ask")
				ask = b;
		}
		for (QLineEdit *e : v.findChildren<QLineEdit *>())
			if (e->accessibleName() == "Their card")
				card = e;
		if (add)
			add->click();
		CHECK(card && ask && card->isVisibleTo(&v), "Add from a card did not ask the card inline");
		v.show();
		if (card && ask) {
			card->setText(QStringLiteral("hello there"));
			ask->setFocus();
			ask->click();
		}
		CHECK(card && card->isVisibleTo(&v) && v.status() == "That is not a fuzznet card: it begins FZC1:.",
		      "a card asked inline was not read as add_contact reads one");
		/* THE FOCUS ON THE CARD TO MEND, not left on Ask (fuzzypickles'
		 * walk, 20261224T0251Z). */
		CHECK(card && v.focusWidget() == card && card->selectedText() == "hello there",
		      "the focus stayed on Ask after a card that is none");
		/* A GROUP'S CODE in the same line, sec 2270, is looked at in a panel of its own. */
		if (card && ask) {
			CHECK(v.join_panel()->isHidden(), "joining a group is offered with no code");
			card->setText(QStringLiteral("FZG1:ABCD"));
			ask->click();
			CHECK(v.join_panel()->isVisibleTo(&v) && !card->isVisibleTo(&v)
			              && v.join_panel()->findChild<QLineEdit *>()->text() == "FZG1:ABCD",
			      "a group's code was asked as a contact's card");
		}
		v.hide();
	}
	CHECK(v.minimumSizeHint().width() <= 320, "the view was wider than a 320 px screen");
	/* A PHONE'S WIDTH FOLDS THE KEY COLUMN AWAY (sec 1558), and a wide one
	 * brings it back. */
	{
		auto *t = v.findChild<QTableWidget *>();
		v.show();
		v.resize(320, 600);
		const bool folded = t && t->isColumnHidden(1);
		v.resize(800, 600);
		CHECK(folded && !t->isColumnHidden(1), "the key column did not fold away at a phone's width");
		CHECK(t && t->horizontalHeader()->sectionResizeMode(1) == QHeaderView::ResizeToContents,
		      "a short key was cut to its column's default width");
	}

	/* THE CAMERA STOPS WHEN A CARD IS READ, refused or not, and when the
	 * page is put away; what it sees is shown meanwhile (fuzzypickles'
	 * Android walk, items 1 and 2). No camera here: Scan's words and the
	 * picture shown say whether the view stopped it. */
	if (fzn_qr_frame_reader::built()) {
		QPushButton *scan = nullptr;
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->accessibleName() == "Scan their card with the camera")
				scan = b;
		v.offer_card(QString::fromLatin1(ADA_CARD));
		if (scan)
			scan->setText("Stop the camera");
		v.camera_frame(drawn("HELLO", 3));
		const bool seen = v.viewfinder_shown();
		v.name_allowed([](const QString &) { return QStringLiteral("not that name"); });
		v.camera_frame(drawn(ADA_CARD, 3));
		v.name_allowed(nullptr);
		CHECK(scan && seen && scan->text() == "Scan" && !v.viewfinder_shown() && v.status() == "not that name",
		      "a card read and refused left the camera running, or nothing it saw was shown");
		if (scan)
			scan->setText("Stop the camera");
		v.camera_frame(drawn("HELLO", 4));
		v.hide();
		CHECK(scan && scan->text() == "Scan" && !v.viewfinder_shown(), "the page put away left the camera running");
		v.show();
	}
	/* THE CAMERA REFUSED (fuzzypickles' Android walk, item 12): said, and
	 * the host's way on offered where it gives one. */
	{
		QPushButton *scan = nullptr, *allow = nullptr;
		int allowed = 0;
		for (QPushButton *b : v.findChildren<QPushButton *>()) {
			if (b->accessibleName() == "Scan their card with the camera")
				scan = b;
			if (b->text() == "Allow it")
				allow = b;
		}
		v.offer_card(QString::fromLatin1(ADA_CARD));
		fzn_camera_feed::set_test_refused(true);
		if (scan && scan->isEnabled())
			scan->click();
		const bool unoffered = !v.allow_camera_offered() && v.status().contains("not allowed");
		fzn_on_allow([&allowed](int what) {
			allowed = what;
			return true;
		});
		if (scan && scan->isEnabled())
			scan->click();
		if (allow && v.allow_camera_offered())
			allow->click();
		if (scan && scan->isEnabled())
			CHECK(unoffered && allow && allowed == FZN_ALLOW_CAMERA && !v.allow_camera_offered(),
			      "a refused camera was not said, or the host's way to allow it not offered");
		fzn_on_allow(nullptr);
		fzn_camera_feed::set_test_refused(false);
	}
	/* ENTER IN THE CARD'S NAME ASKS IT (fuzzypickles' Android walk, item 4), though a contact
	 * is chosen, with the name this user gives of themselves; Approve stands beside the name. */
	{
		QLineEdit *name_box = nullptr, *card_name = nullptr;
		QPushButton *approve_button = nullptr;
		for (QLineEdit *e : v.findChildren<QLineEdit *>()) {
			if (e->accessibleName() == "Name")
				name_box = e;
			if (e->accessibleName() == "What you call them")
				card_name = e;
		}
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Approve")
				approve_button = b;
		v.refresh();
		v.select_contact(0);
		v.offer_card(QString::fromLatin1(ADA_CARD));
		v.set_card_names(QStringLiteral("ada_l"), QStringLiteral("Bo B"));
		last[0] = '\0';
		if (card_name)
			card_name->returnPressed();
		CHECK(card_name && !strncmp(last, "add contact ada_l FZC1:", 23) && card_name->text().isEmpty(),
		      "Enter in the name did not ask the card waiting");
		CHECK(!strncmp(asked_as, "Bo%20B", 6), qPrintable("who was asked is told this user's name as " + QString::fromUtf8(asked_as)));
		v.set_card_names(QString(), QString());
		CHECK(name_box && approve_button && approve_button->isVisibleTo(&v)
		              && approve_button->mapTo(&v, QPoint(0, 0)).y() > name_box->mapTo(&v, QPoint(0, 0)).y()
		              && approve_button->mapTo(&v, QPoint(0, 0)).y() - name_box->mapTo(&v, QPoint(0, 0)).y() < 120,
		      "Approve was not beside the name it approves under");
	}

	/* AT A PHONE'S FONT SCALE 2.0 (fuzzypickles' Android walk, item 10):
	 * Copy my card and Add from a card one under the other, not wider than
	 * the screen. */
	{
		QPushButton *copy = nullptr, *add = nullptr;
		for (QPushButton *b : v.findChildren<QPushButton *>()) {
			if (b->text() == "Copy my card")
				copy = b;
			if (b->text() == "Add from a card")
				add = b;
		}
		const QFont was = v.font();
		QFont big = was;
		big.setPointSizeF(was.pointSizeF() > 0 ? was.pointSizeF() * 2 : 20.0);
		v.setFont(big);
		QApplication::processEvents();
		/* THE PAIR ASKS NO MORE WIDTH THAN THE WIDER OF THEM: laid out
		 * as narrow as that, one stands under the other. */
		const int wider = copy && add ? std::max(copy->sizeHint().width(), add->sizeHint().width()) : 0;
		QLayout *pair = nullptr;
		for (QLayout *l : v.findChildren<QLayout *>())
			if (copy && l->indexOf(copy) >= 0)
				pair = l;
		CHECK(pair && pair->minimumSize().width() <= wider + pair->contentsMargins().left() + pair->contentsMargins().right()
		              && pair->heightForWidth(wider) > 2 * copy->sizeHint().height(),
		      "at a large font the card buttons asked for both side by side, past a phone's screen");
		v.setFont(was);
		v.resize(800, 600);
		QApplication::processEvents();
		CHECK(copy && add && add->y() == copy->y(), "at room for both the card buttons were not side by side");
	}

	/* THIS USER'S PICTURE, sec 2225: chosen from a file, given to the node small and plain, shown,
	 * and taken away; and each contact's on their row. */
	{
		fzn_contacts_view w(node, nullptr);
		picture_node pictures;
		const QByteArray bob = QByteArray::fromHex(BOB), own(32, '\0');
		QTemporaryDir dir;
		const QString file = dir.filePath("me.png");
		QPushButton *choose = nullptr, *away = nullptr;
		auto *mine = w.findChild<QLabel *>("contacts_my_picture");
		QTableWidget *list = nullptr;

		for (QPushButton *b : w.findChildren<QPushButton *>()) {
			choose = b->accessibleName() == "Choose a picture of you" ? b : choose;
			away = b->accessibleName() == "Take your picture away" ? b : away;
		}
		for (QTableWidget *t : w.findChildren<QTableWidget *>())
			list = t->accessibleName() == "Contacts" ? t : list;
		w.show();
		CHECK(w.refresh() && choose && away && mine && list && !choose->isVisible() && !w.picture_offered(),
		      "a picture can be chosen on a node that has said nothing of them");
		pictures.add(bob, picture_bytes(QColor(0, 90, 0)));
		w.answer_binary(picture_node::answer, &pictures);
		w.picture_event("own");
		CHECK(picture_until([&]() { return w.picture_offered(); }) && choose->isVisible() && !away->isVisible()
		              && mine->accessibleName() == "No picture of you is chosen",
		      "with none chosen, one is not offered to be, or is to be taken away");
		{
			const QImage i = list->item(0, 0)->icon().pixmap(list->iconSize()).toImage();

			CHECK(!i.isNull() && i.pixelColor(i.width() * 3 / 4, i.height() / 2) == QColor(0, 90, 0), "bob's picture is not on his row");
			CHECK(!list->item(1, 0)->icon().isNull(), "a contact with no picture has no initial");
		}
		fzn_test_shot(&w, "contacts_view_no_picture");

		QFile out(file);
		CHECK(out.open(QIODevice::WriteOnly) && out.write(picture_bytes(QColor(0, 0, 120), 900)) > 0, "fixture: a picture's file");
		out.close();
		CHECK(w.set_picture(file) && !w.set_picture(file) && w.status().startsWith("The picture before it"), "one was not begun, or two at once");
		CHECK(picture_until([&]() { return !w.my_picture().isEmpty(); }) && QImage::fromData(w.my_picture()).size() == QSize(256, 256)
		              && w.my_picture() == pictures.at(own) && !pictures.on_window,
		      "the picture chosen was not given to the node small, or on the window's thread");
		CHECK(w.status() == "Your picture is chosen: your devices and your contacts get it." && away->isVisible()
		              && mine->accessibleName() == "Your picture" && choose->text() == "Choose another...",
		      "a picture chosen is not said to be");
		fzn_test_shot(&w, "contacts_view_picture");
		/* A PHONE, dark, its words half as large again: nothing wider than its screen. */
		{
			const fzn_test_dark dark(true);
			const fzn_test_touch finger;
			fzn_contacts_view phone(node, nullptr);

			phone.answer_binary(picture_node::answer, &pictures);
			phone.resize(320, 900);
			phone.show();
			CHECK(phone.refresh() && picture_until([&]() { return !phone.my_picture().isEmpty(); }), "fixture: a phone's contacts view");
			phone.resize(320, qMax(900, phone.heightForWidth(320)));
			app.processEvents();
			CHECK(phone.minimumSizeHint().width() <= 320, "at a phone's large words the picture's row is wider than its screen");
			for (QTableWidget *t : phone.findChildren<QTableWidget *>())
				CHECK(t->accessibleName() != "Contacts" || t->iconSize().height() <= t->rowHeight(0), "a face is taller than its row, and cut");
			for (QPushButton *b : phone.findChildren<QPushButton *>())
				CHECK(!b->isVisible() || b->width() >= b->sizeHint().width(), qPrintable("cut at a phone's large words: " + b->text()));
			if (const char *to = getenv("FZN_SHOT_DIR"))
				(void)phone.grab().save(QString::fromUtf8(to) + "/contacts_view_picture-dark.png");
		}

		/* SOMEBODY BLOCKED, sec 2293: a contact, asked twice; listed, and let ask again. */
		{
			QPushButton *block = nullptr, *let = nullptr, *asks = nullptr;

			for (QPushButton *b : w.findChildren<QPushButton *>()) {
				block = b->accessibleName() == "Block this contact" ? b : block;
				let = b->text() == "Unblock" ? b : let;
				asks = b->accessibleName() == "Block who asks" ? b : asks;
			}
			pictures.call(bob, "Bob B");
			w.select_contact(0);
			CHECK(block && let && asks && block->isEnabled() && !asks->isEnabled() && w.blocked()->isHidden(), "a contact chosen cannot be blocked");
			block->click();
			CHECK(pictures.blocked.isEmpty() && w.status().startsWith("Press Block again to remove bob and block them"),
			      qPrintable("blocked at one press: " + w.status()));
			block->click();
			CHECK(picture_until([&]() { return !w.blocked()->isHidden(); }) && pictures.blocked.contains(bob)
			              && w.blocked()->shown() == QStringList("Bob B"),
			      qPrintable("those blocked are listed as " + w.blocked()->shown().join('|')));
			fzn_test_shot(&w, "contacts_view_blocked");
			pictures.refuses = true;
			CHECK(w.blocked()->unblock(0) && picture_until([&]() { return w.status() == "Bob B is blocked still: not kept here"; }),
			      qPrintable("a refusal to unblock is said as " + w.status()));
			pictures.refuses = false;
			CHECK(!w.blocked()->unblock(1) && w.blocked()->unblock(0) && picture_until([&]() { return w.blocked()->isHidden(); })
			              && pictures.blocked.isEmpty(),
			      "somebody blocked could not be let ask again");
			CHECK(picture_until([&]() { return !w.blocked()->busy(); }), "fixture: the last look at who is blocked");
			pictures.call(bob, "");
		}

		/* WHAT IS NONE, and what the node will not have, said; the one before stays. */
		CHECK(out.open(QIODevice::WriteOnly) && out.write("a letter, and no picture of anybody") > 0, "fixture: a letter");
		out.close();
		CHECK(w.set_picture(file) && picture_until([&]() { return w.status().startsWith("That file is no picture"); }), "a letter was taken for a picture");
		CHECK(!w.set_picture(dir.filePath("none.png")) && w.status().startsWith("The picture could not be opened"), "a file that is not there");
		pictures.refuses = true;
		CHECK(out.open(QIODevice::WriteOnly) && out.write(picture_bytes(Qt::red)) > 0, "fixture: another");
		out.close();
		CHECK(w.set_picture(file) && picture_until([&]() { return w.status() == "Your picture was not kept: not kept here"; })
		              && QImage::fromData(pictures.at(own)).size() == QSize(256, 256),
		      "the node's refusal of a picture is not said");
		CHECK(w.clear_picture() && picture_until([&]() { return w.my_picture().isEmpty() && !away->isVisible(); }) && pictures.at(own).isEmpty()
		              && w.status() == "Your picture is taken away: your contacts see your initial again.",
		      "the picture was not taken away");

		/* WHAT THIS USER CALLS THEMSELVES, sec 2267. */
		{
			auto *called = w.findChild<QLineEdit *>("contacts_my_name");
			QPushButton *keep = nullptr;

			pictures.refuses = false;
			for (QPushButton *b : w.findChildren<QPushButton *>())
				keep = b->text() == "Save name" ? b : keep;
			CHECK(called && keep && called->isVisible() && !keep->isEnabled() && called->text().isEmpty(), "one's own name is not offered to be said");
			if (called && keep) {
				called->setText(" Ada L ");
				CHECK(keep->isEnabled(), "a name typed cannot be kept");
				keep->click();
				CHECK(picture_until([&]() { return w.my_name() == "Ada L" && !keep->isEnabled(); }) && called->text() == "Ada L"
				              && w.status() == "People in your groups see you as Ada L from now.",
				      "a name given was not kept, or not said to be");
				fzn_test_shot(&w, "contacts_view_name");
				/* SAID ON ANOTHER DEVICE while one is typed here: the typed one stays. */
				called->setText("Ada Lo");
				pictures.call(own, "Countess");
				w.picture_event("own");
				CHECK(picture_until([&]() { return w.my_name() == "Countess"; }) && called->text() == "Ada Lo" && keep->isEnabled(),
				      "a name said elsewhere took what was being typed");
				CHECK(!w.set_my_name(QString(33, 'a')) && w.status() == "That name is too long.", "a name too long was sent");
				pictures.refuses = true;
				CHECK(w.set_my_name("Zoe") && picture_until([&]() { return w.status() == "Your name was not kept: not kept here"; }),
				      "a refused name is not said to be");
				pictures.refuses = false;
				CHECK(w.set_my_name("") && picture_until([&]() { return w.my_name().isEmpty(); }) && w.status().startsWith("Your name is taken away"),
				      "a name could not be taken away");
			}
		}

		/* REMOVED, sec 2337: gone from the list, and back again from where they were removed. */
		{
			QPushButton *back = nullptr, *again = nullptr;

			for (QPushButton *b : w.findChildren<QPushButton *>()) {
				back = b->text() == "Add them back" ? b : back;
				again = b->text() == "Ask again" ? b : again;
			}
			pictures.refuses = false;
			w.select_contact(0);
			CHECK(back && again && !back->isVisibleTo(&w) && !again->isVisibleTo(&w), "one is offered back with nobody removed");
			write_reply = "ok";
			CHECK(w.remove() && !back->isVisibleTo(&w), "fixture: bob is listed still");
			bob_gone = 1;
			CHECK(w.refresh() && back->isVisibleTo(&w) && w.status().startsWith("bob is removed. Add them back now"),
			      qPrintable("once removed, somebody cannot be had back: " + w.status()));
			fzn_test_shot(&w, "contacts_view_removed");
			last[0] = '\0';
			back->click();
			CHECK(!strcmp(last, "add contact bob " BOB) && w.status() == "bob is a contact again." && !back->isVisibleTo(&w),
			      qPrintable("somebody removed came back as " + QString::fromUtf8(last) + "|" + w.status()));
			/* WHO WAS ASKED AND NEVER ANSWERED is asked anew, once their time is over and not before. */
			w.select_contact(0);
			CHECK(!again->isVisibleTo(&w), "who may still answer is offered to be asked again");
			alice_until = "1700000000";
			CHECK(w.refresh() && w.contacts() == QStringList("alice da40000000000000 (Asked; no answer came)"), "fixture: alice never answered");
			w.select_contact(0);
			CHECK(again->isVisibleTo(&w), "who never answered cannot be asked again");
			fzn_test_shot(&w, "contacts_view_ask_again");
			again->click();
			CHECK(picture_until([&]() { return w.status() == "Asked alice again to be a contact; they answer from their requests."; })
			              && pictures.asked_again == QByteArray::fromHex(DAN) + QByteArray("\5alice"),
			      qPrintable("alice was asked again as " + QString::fromLatin1(pictures.asked_again.toHex()) + "|" + w.status()));
			pictures.refuses = true;
			CHECK(w.ask_again() && picture_until([&]() { return w.status() == "alice was not asked again: not kept here"; }),
			      qPrintable("why one is not asked again is not said: " + w.status()));
			pictures.refuses = false;
			alice_until = "4102444800";
			bob_gone = 0;
			CHECK(w.refresh(), "fixture: bob is back");
			/* A CARD'S LINE, with whose name each is. */
			w.offer_card(QString::fromLatin1(ADA_CARD));
			fzn_test_shot(&w, "contacts_view_card");
			w.select_request(0);
			fzn_test_shot(&w, "contacts_view_request");
			CHECK(fzn_test_past_phone(&w).isEmpty(), qPrintable("the contacts is wider than a phone with large letters: " + fzn_test_past_phone(&w)));
			w.select_contact(-1);
		}

		/* WHO A STRANGER ASKING MAY BE, sec 2266: one in a group with this user is said to be. */
		pictures.with.insert(QByteArray::fromHex(EVE), "kin");
		pictures.refuses = false;
		w.select_request(0);
		CHECK(!w.request_detail(0).contains("kin"), "fixture: a group said before the node was asked");
		CHECK(w.refresh() && picture_until([&]() { return w.request_detail(0).contains("They are in kin with you."); }),
		      "a request does not say which group its asker shares");
		w.select_request(0);
		CHECK(w.status().contains("They are in kin with you."), "the group shared is not on the request chosen");
		/* AND WHO INTRODUCED THEM, sec 2284, by this user's name for them. */
		CHECK(!w.request_detail(0).contains("introduced"), "a request nobody brought is said to be introduced");
		pictures.met.insert(QByteArray::fromHex(EVE), QByteArray::fromHex(BOB));
		CHECK(w.refresh() && picture_until([&]() { return w.request_detail(0).contains("bob introduced them to you."); }),
		      qPrintable("a request does not say who introduced its asker: " + w.request_detail(0)));
		CHECK(w.status().contains("bob introduced them to you."), "who introduced them is not on the request chosen");
	}

	silent = 1;
	CHECK(!v.refresh() && v.status() == "The node did not answer.", "a silent node was not said so");

	/* A NAME IN A CELL, sec 2370: drawn apart, and held as it is. */
	for (QTableWidget *t : v.findChildren<QTableWidget *>()) {
		const auto *draws = qobject_cast<QStyledItemDelegate *>(t->itemDelegate());

		CHECK(draws && draws->displayText(QString::fromUtf8("אורי 2"), QLocale::c()) == QChar(0x2068) + QString::fromUtf8("אורי 2") + QChar(0x2069)
		              && draws->displayText(QStringLiteral("Ann 2"), QLocale::c()) == QStringLiteral("Ann 2"),
		      "a name that runs to the left has its number at the wrong end");
	}
	CHECK(0, "deliberate");
	failures--;
	fzn_test_shot(&v, "contacts_view");
	if (failures) {
		fprintf(stderr, "gui contacts_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui contacts_view_test: all %d checks passed\n", checks);
	return 0;
}
