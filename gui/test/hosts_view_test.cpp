/*
 * hosts_view_test -- this user's other hosts on a widget, sec 1124, against
 * a scripted node behind the ask callback: two hosts listed, one with no
 * address said so, an address set on the chosen host by its key, a malformed
 * address refused unasked, a host made an admin with its chain shown and
 * whom this host granted named (sec 1157), a chain applied and a bad one
 * refused, a host unlinked in two presses and linked again (sec 1595), and
 * a node that does not answer.
 */

#include "../hosts_view.h"
#include "sole_node.h"
#include "../staged_file.h"
#include "../count_words.h"
#include "many_hosts.h"
#include "font_scale.h"
#include "shot.h"

#include <QStyledItemDelegate>
#include <QLocale>
#include <QFileInfo>
#include <QEventLoop>
#include <QElapsedTimer>
#include <QDateTime>
#include <QTemporaryDir>
#include <QStandardPaths>
#include <QFile>
#include <QDir>
#include <QCheckBox>
#include <QHeaderView>
#include <QApplication>
#include <QElapsedTimer>
#include <QThread>
#include <QTimer>

#include <atomic>
#include <functional>
#include <utility>
#include <QTextDocument>
#include <QScrollBar>
#include <QPlainTextEdit>
#include <QLineEdit>
#include <QLabel>
#include <QMap>
#include <QMouseEvent>
#include <QPushButton>
#include <QTableWidget>

#include <fcntl.h>
#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                    \
	do {                                                                                 \
		checks++;                                                                    \
		if (!(cond)) {                                                               \
			failures++;                                                          \
			fprintf(stderr, "  FAIL hosts_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                            \
	} while (0)

#define PHONE "0a0a000000000000000000000000000000000000000000000000000000000001"
#define DESK "0b0b000000000000000000000000000000000000000000000000000000000002"

#define ROOT "0c0c000000000000000000000000000000000000000000000000000000000003"

static const char *leave_state;
static int leave_lacks, leaves, leaves_anyway;
static int silent, resets, phone_unlinked, unlinks, relinks, estate_unlinks, estate_relinks;
static char last[200];
static int granted;
/* THIS DEVICE'S NAME AS SET, sec 1714: "" set nowhere, "desk" its plain one. */
static char own_name[64];
static int name_clears;

/* A SPARE LISTED ONLY A MOMENT AFTER IT IS MADE, as a node may list it. */
static int spare_late;
/* A SPARE MADE AND NOT ANSWERED FOR (sec 2028). */
static int spare_silent;
static int secret_work = 1, hand_busy;
static const char *desk_heard;
static int desk_at;
static int backed_up_at, backup_refused, spare_made, spare_refused, halted_by_desk, trusted_k = 1, secret_state, spare_in_hand;
/* THIS HOST'S MARKS OF THE SPARES IT SHOWED, sec 2055, by `spare/written/` and
 * the first 32 hex of the key, kept across the views a test makes as a node
 * keeps them across a window closed. */
static QMap<QByteArray, QByteArray> spare_marks;
/* THE MARK REFUSED, so a spare shown stays marked shown. */
static int spare_mark_refused;
#define SPARE "FZS1:ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFGHIJKLMNOPQRSTUVWXYZ"
static QByteArray restored_read;
static QString backup_beside;
static int not_kept;
/* STARTED AGAIN as the device a restore made it (sec 2192). */
static int answers_as_other;

/* THE BACKUP OR RESTORE BEGUN, waited for as the window waits: whether it was begun and done. */
static bool ended(const fzn_hosts_view &v, bool begun)
{
	QElapsedTimer t;

	t.start();
	while (begun && v.backup_under_way() && t.elapsed() < 20000)
		QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
	return begun && v.backup_done();
}
/* A HAND-OVER, sec 2035: how many asks, the looks it lacks for, and whether the one asked is in charge. */
static int hand_asks, hand_lacking_looks, hand_not_in_charge, hand_files, hand_other;

/* THE CHOSEN HOST ITS MACHINE'S OWN, sec 1900: 2 to refuse a change. */
static int machine_own;
/* THE PHONE IN CHARGE AS A FALLBACK, sec 1939: 1 so, 2 refusing to be. */
static int fallback, fallback_waits;

/* A HOST MADE TO RING, sec 2190: how the phone's stands, and an ask refused. */
static const char *ring_state = "asking,0,-,-,-,0";
/* WHAT IS DONE once how it rings was read, and before that is said. */
static std::function<void()> since_read;
static int ring_refused;

/* THE DESK BEARING THE PHONE'S NAME, sec 2190; and a node that takes its time, with how often it was
 * asked meanwhile. */
static int twins, phone_out;
static std::atomic<int> slow_ms, slow_asks, slow_in_window;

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
	if (twins && !strncmp(line, "grant admin ", 12)) {
		snprintf(last, sizeof last, "%s", line);
		return (size_t)snprintf(reply, cap, "ok h1 aaaa bbbb cccc\n");
	}
	if (!strcmp(line, "add ring " PHONE)) {
		snprintf(last, sizeof last, "%s", line);
		return ring_refused ? (size_t)snprintf(reply, cap, "error too many are asked at once\n")
		                    : (size_t)snprintf(reply, cap, "ok there," PHONE ",%s,phone\n", ring_state);
	}
	if (!strcmp(line, "remove ring " PHONE)) {
		snprintf(last, sizeof last, "%s", line);
		return (size_t)snprintf(reply, cap, "ok 1\n");
	}
	if (!strcmp(line, "list ring 0")) {
		const size_t n = (size_t)snprintf(reply, cap, "ok 0 2 0 here," PHONE ",told,100,-,-,-,0,phone there," PHONE ",%s,phone\n", ring_state);
		const auto then = std::exchange(since_read, nullptr);

		if (then)
			then();
		return n;
	}
	/* ADMIN, sec 1157: the phone granted, the grants listed, a chain kept. */
	if (!strcmp(line, "grant admin " PHONE)) {
		granted = 1;
		return (size_t)snprintf(reply, cap, "ok h1 aaaa bbbb cccc\n");
	}
	/* A SHARE GRANT THAT LAPSED, and a read that fails (sec 1542). */
	if (!strcmp(line, "list grant 0") && granted == 2)
		return (size_t)snprintf(reply, cap, "ok 1 0 " PHONE ",share,1700000000,1\n");
	if (!strcmp(line, "list grant 0") && granted == 3)
		return (size_t)snprintf(reply, cap, "error the store refused\n");
	if (!strcmp(line, "list grant 0"))
		return granted ? (size_t)snprintf(reply, cap, "ok 2 0 " PHONE ",admin,0,1 %064d,admin,0,0\n", 5)
		               : (size_t)snprintf(reply, cap, "ok 0 0\n");
	if (!strcmp(line, "set admin h1 dddd eeee"))
		return (size_t)snprintf(reply, cap, "ok\n");
	if (!strncmp(line, "set admin ", 10))
		return (size_t)snprintf(reply, cap, "malformed that chain does not verify\n");
	/* THE DESK PAIRED and no way to it, sec 2218, last heard so many seconds ago, or never. */
	if (!strcmp(line, "list sibling 0") && desk_heard)
		return (size_t)snprintf(reply, cap, "ok 2 0 %s,-,unlinked,-,phone %s,%s,paired,%s,desk\n", PHONE, DESK,
		                        desk_at ? "192.0.2.9:4000" : "-", desk_heard);
	if (!strcmp(line, "list sibling 0"))
		return (size_t)snprintf(reply, cap, phone_out ? "ok 2 0 %s,192.0.2.4:4000,%s,9,- %s,-,unpaired,-,%s\n" : "ok 2 0 %s,192.0.2.4:4000,%s,9,phone %s,-,unpaired,-,%s\n",
		                        PHONE, phone_out ? "out" : phone_unlinked ? "unlinked" : "paired", DESK, twins ? "phone" : "desk");
	/* UNLINKING, sec 1595: the phone unlinked and linked again by its key. */
	if (!strcmp(line, "remove sibling " PHONE)) {
		unlinks++;
		phone_unlinked = 1;
		return (size_t)snprintf(reply, cap, "ok unlinked here only; it is not revoked\n");
	}
	if (!strcmp(line, "add sibling " PHONE)) {
		relinks++;
		phone_unlinked = 0;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	/* AND FOR THE ESTATE, sec 1606: the phone's cell set and cleared. */
	if (!strcmp(line, "set setting host=" PHONE " host/unlinked on")) {
		estate_unlinks++;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "remove setting host=" PHONE " host/unlinked")) {
		estate_relinks++;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	/* WHO THIS HOST IS, for its reset (sec 1215): desk, of the user ROOT. */
	if (!strcmp(line, "get identity"))
		return (size_t)snprintf(reply, cap, "ok %s %s\n", answers_as_other ? PHONE : DESK, ROOT);
	if (!strcmp(line, "get setting host host/name"))
		return (size_t)snprintf(reply, cap, "ok host %s\n", own_name[0] ? own_name : "desk");
	if (!strcmp(line, "get schema host/name"))
		return (size_t)snprintf(reply, cap, "ok host/name,text,host,1,32,-,-,safe,name\n");
	if (!strcmp(line, "get setting here host/name"))
		return own_name[0] ? (size_t)snprintf(reply, cap, "ok host 0 %s\n", own_name)
		                   : (size_t)snprintf(reply, cap, "ok absent\n");
	if (!strncmp(line, "set setting host host/name", 26)) {
		/* AS THE NODE: a name is 1 to 32 bytes, so none is refused. */
		if (strlen(line) <= 27)
			return (size_t)snprintf(reply, cap, "malformed host/name takes 1 to 32 bytes\n");
		snprintf(own_name, sizeof own_name, "%s", line + 27);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "remove setting host host/name")) {
		own_name[0] = '\0';
		name_clears++;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	/* WHAT THIS HOST HOLDS, sec 1505: member usable, admin not verifying,
	 * to lapse on 2030-01-01. */
	if (!strcmp(line, "list capability"))
		return (size_t)snprintf(reply, cap, "ok 2 member,1,1,0 admin,0,2,1893456000\n");
	if (!strcmp(line, "get message owed"))
		return (size_t)snprintf(reply, cap, "ok 0 0 0\n");
	if (!strcmp(line, "get node"))
		return (size_t)snprintf(reply, cap, "ok udp 4000 started 1\n");
	if (!strcmp(line, "remove identity " DESK)) {
		resets++;
		return (size_t)snprintf(reply, cap, "ok 12\n");
	}
	/* LEAVING, sec 2256: asked of whichever is in charge. */
	if (!strcmp(line, "fetch apart")) {
		leave_state = leave_lacks ? "lacking " PHONE " 1 0:1:files" : "all " PHONE " 40";
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strncmp(line, "add apart out", 13)) {
		if (!strcmp(line + 13, "-anyway"))
			leaves_anyway++;
		else
			leaves++;
		leave_state = "out " PHONE;
		return (size_t)snprintf(reply, cap, "ok " DESK " -\n");
	}
	if (leave_state && !strcmp(line, "get apart"))
		return (size_t)snprintf(reply, cap, "ok %s\n", leave_state);
	if (!strcmp(line, "fetch apart " PHONE)) {
		if (hand_busy > 0 && hand_busy--)
			return (size_t)snprintf(reply, cap, "error another device is being asked already: in a moment\n");
		hand_asks++;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "get apart")) {
		if (hand_other)
			return (size_t)snprintf(reply, cap, "ok all %s 40\n", DESK);
		if (hand_files)
			return (size_t)snprintf(reply, cap, "ok lacking %s 2 0:1:files,8:1:files'+keys\n", PHONE);
		if (hand_not_in_charge)
			return (size_t)snprintf(reply, cap, "ok failed that device is not one in charge that this host reaches\n");
		if (hand_lacking_looks > 0 && hand_lacking_looks--)
			return (size_t)snprintf(reply, cap, "ok lacking %s 2 7:2:lines\n", PHONE);
		return (size_t)snprintf(reply, cap, "ok all %s 40\n", PHONE);
	}
	if (!strcmp(line, "remove backup")) {
		not_kept++;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "get backup"))
		return backed_up_at ? (size_t)snprintf(reply, cap, "ok %d\n", backed_up_at)
		                    : (size_t)snprintf(reply, cap, "ok never\n");
	/* k, sec 1937: four in charge, and k as this device asked it (one asking is enough here). */
	/* THE SECRET, sec 1938: made, worked on, done. */
	if (!strcmp(line, "add secret")) {
		secret_state = 1;
		return (size_t)snprintf(reply, cap, "ok tabek moril sudak 3600\n");
	}
	if (!strncmp(line, "put secret ", 11)) {
		if (strcmp(line + 11, "tabek moril sudak"))
			return (size_t)snprintf(reply, cap, "error a letter of the secret is wrong, or two are the wrong way round: read it again\n");
		secret_state = 2;
		return (size_t)snprintf(reply, cap, "ok 3600\n");
	}
	if (!strcmp(line, "get secret"))
		return secret_state == 1   ? (size_t)snprintf(reply, cap, "ok making 900 3600 %064d\n", secret_work)
		       : secret_state == 4 ? (size_t)snprintf(reply, cap, "ok made %064d\n", 7)
		       : secret_state == 2 ? (size_t)snprintf(reply, cap, "ok opening 1800 3600\n")
		       : secret_state == 3 ? (size_t)snprintf(reply, cap, "ok opened %064d\n", 7)
		                           : (size_t)snprintf(reply, cap, "ok none\n");
	if (!strcmp(line, "get trusted-k"))
		return (size_t)snprintf(reply, cap, "ok %d 4 %d\n", trusted_k, trusted_k);
	if (!strncmp(line, "set trusted-k ", 14)) {
		trusted_k = atoi(line + 14);
		return (size_t)snprintf(reply, cap, "ok %d\n", trusted_k);
	}
	if (!strcmp(line, "get halt"))
		return (size_t)snprintf(reply, cap, halted_by_desk ? "ok halted " DESK "\n" : "ok none\n");
	if (!strcmp(line, "add halt")) {
		halted_by_desk = 1;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "remove halt")) {
		if (!halted_by_desk)
			return (size_t)snprintf(reply, cap, "error no halt this device pressed stands\n");
		halted_by_desk = 0;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "get spare"))
		return (size_t)snprintf(reply, cap, spare_in_hand ? "ok held 540\n" : "ok none\n");
	if (!strcmp(line, "list spare"))
		return (size_t)snprintf(reply, cap, spare_made && !spare_late ? "ok 1 " DESK ",1796774400\n" : "ok 0\n");
	/* OVER SSH, sec 1893: read as a host is chosen, and not kept as what was last asked. */
	if (!strncmp(line, "get setting host net/ssh/", 25))
		return (size_t)snprintf(reply, cap, "ok absent\n");
	if (!strcmp(line, "list root"))
		return (size_t)snprintf(reply, cap, fallback == 1 ? "ok 1 2 " DESK ",acting " PHONE ",fallback\n" : "ok 1 1 " DESK ",acting\n");
	if (!strcmp(line, "add fallback " PHONE)) {
		if (fallback == 2)
			return (size_t)snprintf(reply, cap, "denied this device is not in charge\n");
		fallback = 1;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	/* SIGNED HERE AND IN CHARGE STILL, k wanting one more (sec 2026). */
	if (!strcmp(line, "remove root " PHONE) && fallback_waits)
		return (size_t)snprintf(reply, cap, "ok " PHONE " waiting 1\n");
	if (!strcmp(line, "remove root " PHONE)) {
		fallback = 0;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (strstr(line, " host/machine-own") && !strncmp(line, "get ", 4))
		return (size_t)snprintf(reply, cap, machine_own ? "ok root on\n" : "ok absent\n");
	/* THE MARK, as the node answers a setting declared host's: its schema, its
	 * value here, and a value set -- not kept as what was last asked. */
	if (!strncmp(line, "get schema spare/written/", 25))
		return (size_t)snprintf(reply, cap, "ok %s,text,host,5,7,-,-,advanced,mark\n", line + 11);
	if (!strncmp(line, "get setting here spare/written/", 31)) {
		const QByteArray mark = spare_marks.value(QByteArray(line + 31));
		return mark.isEmpty() ? (size_t)snprintf(reply, cap, "ok absent\n")
		                      : (size_t)snprintf(reply, cap, "ok host 0 %s\n", mark.constData());
	}
	if (!strncmp(line, "set setting host spare/written/", 31) && spare_mark_refused)
		return (size_t)snprintf(reply, cap, "error the store refused\n");
	if (!strncmp(line, "set setting host spare/written/", 31)) {
		const QList<QByteArray> w = QByteArray(line + 31).split(' ');
		spare_marks.insert(w.value(0), w.value(1));
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (strcmp(line, "list power 0") != 0)
		snprintf(last, sizeof last, "%s", line);
	if (strstr(line, " host/machine-own")) {
		if (machine_own == 2)
			return (size_t)snprintf(reply, cap, "denied only one in charge may\n");
		machine_own = !strncmp(line, "set ", 4);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	/* A SPARE, sec 1870: made and answered once; one typed in, in hand ten minutes. */
	if (!strcmp(line, "add spare")) {
		if (spare_refused)
			return (size_t)snprintf(reply, cap, "error this device is not in charge, so it can make no spare: make it on one that is\n");
		spare_made = 1;
		if (spare_silent)
			return 0;
		return (size_t)snprintf(reply, cap, "ok " SPARE " " DESK "\n");
	}
	if (!strncmp(line, "put spare ", 10)) {
		spare_in_hand = !strcmp(line + 10, SPARE);
		return (size_t)snprintf(reply, cap, strcmp(line + 10, SPARE) ? "error a letter or digit of that spare's text is wrong: read it again\n"
		                                                             : "ok " DESK " 600\n");
	}
	if (!strcmp(line, "remove root " DESK) && spare_made) {
		snprintf(last, sizeof last, "%s", line);
		spare_made = 0;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "remove spare")) {
		snprintf(last, sizeof last, "%s", line);
		spare_in_hand = 0;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	/* ONE FILE, sec 1761: made where the node is told, as the node does, or
	 * refused; one restored is read there. */
	if (!strncmp(line, "put backup-file ", 16)) {
		const QByteArray path = QByteArray(line + 16).split(' ').value(0);
		QFile f(QString::fromUtf8(path));
		backup_beside = QFileInfo(f.fileName()).absolutePath();
		if (backup_refused)
			return (size_t)snprintf(reply, cap, "error the file would not be written: is there room?\n");
		if (f.exists() || !f.open(QIODevice::WriteOnly) || f.write("sealed") != 6)
			return (size_t)snprintf(reply, cap, "error a file of that name is there already\n");
		backed_up_at = 1796774400; /* 2026-12-09 */
		return (size_t)snprintf(reply, cap, "ok 39 7527\n");
	}
	if (!strncmp(line, "put restore ", 12)) {
		QFile f(QString::fromUtf8(QByteArray(line + 12).split(' ').value(0)));
		restored_read = f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray();
		return restored_read == "sealed" ? (size_t)snprintf(reply, cap, "ok 39 1796774400\n")
		                                 : (size_t)snprintf(reply, cap, "error that is not a backup\n");
	}
	/* A BACKUP: three files, or a directory that is not empty refused. */
	if (!strcmp(line, "put backup /tmp/fzn-hosts-backup-test"))
		return (size_t)snprintf(reply, cap, "ok 3\n");
	if (!strncmp(line, "put backup ", 11))
		return (size_t)snprintf(reply, cap, "denied the directory is not empty\n");
	return (size_t)snprintf(reply, cap, "ok\n");
}

/* HOW OFTEN A CELL IS MEASURED for its column's width, sec 2355. */
struct measured : QStyledItemDelegate {
	mutable long n = 0;
	QSize sizeHint(const QStyleOptionViewItem &option, const QModelIndex &index) const override
	{
		n++;
		return QStyledItemDelegate::sizeHint(option, index);
	}
};

/* THREE HUNDRED HOSTS, sec 2355: each column as wide as what it holds was measured again at each
 * of the 900 cells set, and a refresh held the window for seven seconds. */
static void hundreds(QApplication &app)
{
	fzn_hosts_view w(many_hosts, nullptr);
	auto *t = w.findChild<QTableWidget *>();
	measured m;

	if (t)
		t->setItemDelegate(&m);
	w.resize(900, 600);
	w.show();
	app.processEvents();
	CHECK(w.refresh() && t && t->rowCount() == 300 && t->item(299, 0) && t->item(299, 0)->text() == many_name(300), "fixture: three hundred hosts");
	if (!t)
		return;
	QTableWidgetItem *was = t->item(200, 0);
	{
		const QSignalBlocker quiet(t->model());

		for (int i = 0; i < 300; i++)
			for (int c = 0; c < t->columnCount(); c++)
				t->item(i, c)->setText("another");
	}
	app.processEvents();
	m.n = 0;
	many_hosts_later = 30;
	CHECK(w.refresh() && t->item(200, 0) == was && t->item(7, 0)->text() == many_name(8), "a refresh made the cells anew, or left one as it was");
	/* A FEW TIMES A CELL, and not every row of a column at each cell set in it. */
	app.processEvents();
	CHECK(m.n > 0 && m.n < 20L * 300 * t->columnCount(),
	      qPrintable(QString("filled, the columns were measured again at each cell: %1 measured").arg(m.n)));
	many_hosts_later = 0;
	t->setItemDelegate(nullptr);

	CHECK(fzn_first_names({ "a", "b", "c" }, 2) == "a, b, c" && fzn_first_names({ "a", "b", "c", "d" }, 2) == "a, b and 2 more",
	      "a long run of names was said whole, or a short one cut");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_hosts_view v(node, nullptr);
	const auto read = [&app](const fzn_hosts_view &of) {
		QElapsedTimer waited;

		waited.start();
		do
			app.processEvents(QEventLoop::AllEvents, 20);
		while (of.reading() && waited.elapsed() < 10000);
		return !of.reading();
	};

	/* WHAT THIS HOST HOLDS, sec 1505, read with the host itself. */
	CHECK(v.refresh() && v.held() == "This host holds: member (usable), admin (does not verify) until 2030-01-01.",
	      "what this host holds, and whether each is usable, was not said");

	/* THIS DEVICE'S NAME, sec 1714: set nowhere, the box empty and its
	 * plain name the hint; renamed, set for this host, shown and said;
	 * typed and not saved, kept across a refresh; too long, refused and
	 * nothing set; emptied, cleared, the plain name again. */
	CHECK(v.name_text().isEmpty() && v.name_hint() == "desk", "a device's name set nowhere was not shown as its plain one");
	v.set_name_text(QStringLiteral(" study "));
	CHECK(v.rename() && !strcmp(own_name, "study") && v.name_text() == "study" && v.name_hint() == "study"
	              && v.status() == "This device is called study now; your other devices list it so.",
	      "a name typed was not set for this host, shown, and said");
	v.set_name_text(QStringLiteral("stud"));
	CHECK(v.refresh() && v.name_text() == "stud", "a refresh wiped a name being typed");
	v.set_name_text(QString(33, QLatin1Char('x')));
	CHECK(!v.rename() && !strcmp(own_name, "study") && v.status().startsWith("A device's name is at most 32 bytes"),
	      "a name past 32 bytes was not refused before the node");
	v.set_name_text(QString());
	CHECK(v.rename() && !own_name[0] && name_clears == 1 && v.name_text().isEmpty() && v.name_hint() == "desk"
	              && v.status() == "This device goes by its plain name, desk, again.",
	      "an emptied name did not clear the setting and go back to the plain one");
	CHECK(v.refresh() && v.name_text().isEmpty(), "fixture: the name set nowhere again");

	CHECK(v.refresh()
	              && v.rows() == QStringList({ "phone | 0a0a000000000000 | 192.0.2.4:4000 | yes",
	                                           "desk | 0b0b000000000000 | not known | no" }),
	      "the hosts were not listed with their keys, addresses and pairing");

	/* ONE THIS DEVICE HAS NO WAY TO, sec 2218: said, with what mends it. Not one unlinked, not
	 * one that asks here and did lately, and not one with a way. */
	CHECK(v.unreached().isEmpty(), "a host not paired was said to be out of reach");
	desk_heard = "-";
	CHECK(v.refresh() && v.unreached().startsWith("This device does not know where to find desk,")
	              && v.unreached().endsWith("press \"Set address\"."),
	      "a device no way is known to was not said");
	desk_heard = "700";
	CHECK(v.refresh() && v.unreached().contains("desk"), "one long silent with no way to it was not said");
	desk_heard = "30";
	CHECK(v.refresh() && v.unreached().isEmpty(), "one that asked here lately was said to be out of reach");
	desk_heard = "700";
	desk_at = 1;
	CHECK(v.refresh() && v.unreached().isEmpty(), "one with a way was said to have none");
	desk_heard = nullptr;
	CHECK(v.refresh(), "fixture: the hosts as before");

	v.select(1);
	CHECK(v.address_text().isEmpty(), "a host with no address offered one");
	v.set_address_text("198.51.100.7:4000");
	CHECK(v.set_address() && !strcmp(last, "set setting host=" DESK " net/address 198.51.100.7 4000")
	              && v.status() == "desk is reached at 198.51.100.7:4000 now.",
	      "the address was not set on the chosen host by its key");
	v.select(0);
	CHECK(v.address_text() == "192.0.2.4:4000", "the chosen host's address was not offered");
	/* WHAT IS BEING TYPED SURVIVES A POLL (sec 1515). */
	v.set_address_text("10.0.0.");
	CHECK(v.refresh() && v.address_text() == "10.0.0.", "a refresh wiped the address being typed");
	v.set_address_text("nowhere");
	last[0] = '\0';
	CHECK(!v.set_address() && !last[0] && v.status().contains("HOST:PORT"),
	      "an address of the wrong shape was asked");

	/* UNLINKING, sec 1595: the first press says what it is not and asks
	 * nothing; a press armed for one host is not for another; the second
	 * press unlinks, shown so; and an unlinked host is linked again. */
	v.select(0);
	CHECK(v.unlink_text() == "Unlink this host...", "a linked host was not offered unlinking");
	/* THE HOST PROGRAM'S OWN NAME for the page a lost device is dealt with
	 * on, sec 1748, in both places a person is sent there. */
	{
		auto lost = [&v]() {
			for (QLabel *l : v.findChildren<QLabel *>())
				if (l->text().startsWith(QStringLiteral("Lost a device?")))
					return l->text();
			return QString();
		};

		/* THE LOST MARK'S PAGE, not the vote's (fuzzypickles' hosts walk,
		 * item 1): the mark works from any device, the vote does not. */
		CHECK(lost().contains(QStringLiteral("lost or stolen under Machines,")), "no page was named for a lost device");
		v.set_governance_page(QStringLiteral("Estate"));
		v.set_lost_page(QStringLiteral("Devices"));
		CHECK(lost().contains(QStringLiteral("lost or stolen under Devices,")) && !lost().contains("Estate"),
		      "the host program's own page for the lost mark was not named, or the vote's was");
	}
	CHECK(!v.unlink() && !unlinks && v.status().contains("does not revoke")
	              && v.status().contains("under Estate.")
	              && v.status().contains("all your hosts")
	              && v.unlink_text() == "Yes, unlink it",
	      "the first press unlinked, or did not say what unlinking does not do");
	/* WHAT IT ALONE HAS, sec 2215: said before it goes, and of no other. */
	CHECK(!v.status().contains("alone has"), "a device with nothing of its own alone is said to have some");
	v.answer_binary(sole_binary, nullptr);
	sole_files = 3;
	sole_host = DESK;
	v.select(1);
	v.select(0);
	CHECK(!v.unlink() && !v.status().contains("alone has"), "another device's files were said to go with this one");
	sole_host = PHONE;
	v.select(1);
	v.select(0);
	CHECK(!v.unlink() && v.status().contains("It alone has 3 files of your library"),
	      "a device was offered to go, and nothing said what only it has");
	v.answer_binary(nullptr, nullptr);
	v.select(1);
	v.select(0);
	CHECK(v.unlink_text() == "Unlink this host..." && !v.unlink() && !unlinks,
	      "a press armed for one host stayed armed past choosing another");
	CHECK(v.unlink() && unlinks == 1 && estate_unlinks == 1
	              && v.rows().value(0) == "phone | 0a0a000000000000 | 192.0.2.4:4000 | unlinked"
	              && v.status().contains("your hosts send it nothing") && v.unlink_text() == "Link this host again",
	      "the second press did not unlink the chosen host by its key on every host, or was not shown so");
	CHECK(v.unlink() && relinks == 1 && estate_relinks == 1
	              && v.rows().value(0) == "phone | 0a0a000000000000 | 192.0.2.4:4000 | yes"
	              && v.status().contains("linked again"),
	      "an unlinked host was not linked again on every host");
	/* A SPACE INSIDE, OR NONE: refused before the node is asked -- by the
	 * client library itself, which checks the shape (sec 1548). */
	v.set_address_text("192.0.2.9 :4000");
	CHECK(!v.set_address() && !last[0] && v.status().contains("HOST:PORT"), "an address with a space was asked");
	v.set_address_text("   ");
	CHECK(!v.set_address() && !last[0] && v.status().contains("HOST:PORT"), "no address was asked");

	/* MADE TO RING so that it is found, sec 2190: the one chosen, and what comes of it said. */
	{
		QPushButton *ring = nullptr;
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Make it ring")
				ring = b;
		v.select(0);
		if (ring)
			ring->click();
		CHECK(ring && !strcmp(last, "add ring " PHONE) && v.status() == "phone: Not reached yet. It is asked again for some minutes."
		              && ring->text() == "Stop it ringing",
		      qPrintable("the host chosen was not made to ring: " + v.status()));
		v.select(1);
		CHECK(ring && ring->text() == "Make it ring" && !v.rings(), "another host was offered to be stopped");
		v.select(0);
		ring_state = "rings,100,-,-,-,0";
		v.read_rings();
		(void)read(v);
		CHECK(v.status() == "phone: It rings." && v.rings(), qPrintable("that it rings was not said: " + v.status()));
		ring_state = "ended,0,-,-,-,0";
		v.read_rings();
		(void)read(v);
		CHECK(v.status() == "phone: Somebody ended it at the device." && !v.rings() && ring && ring->text() == "Make it ring",
		      qPrintable("that it ended was not said, or it is offered to be stopped: " + v.status()));
		ring_state = "asking,0,-,-,-,0";
		CHECK(v.ring(true) && v.ring(false) && !strcmp(last, "remove ring " PHONE) && v.status() == "phone: It is told to ring no more."
		              && !v.rings(),
		      "it was not told to stop");
		ring_refused = 1;
		CHECK(!v.ring(true) && v.status().startsWith("phone was not asked to ring:") && !v.rings(), "a refusal was said as asked");
		ring_refused = 0;

		/* STOPPED SINCE IT WAS ASKED how that stands: the answer is of what was. */
		CHECK(v.ring(true), "fixture: it is asked");
		ring_state = "rings,100,-,-,-,0";
		v.read_rings();
		CHECK(v.ring(false) && v.ring(true) && read(v) && v.status() == "phone: It rings.", "fixture: rings");
		v.read_rings();
		CHECK(v.ring(false) && read(v) && !v.rings() && v.status() == "phone: It is told to ring no more.",
		      qPrintable("told to stop, it was said to ring on by what was read before: " + v.status()));
		/* AND ENDED THERE, READ, AND MADE TO RING ANEW before that is said: it rings. */
		CHECK(v.ring(true), "fixture: it is asked again");
		ring_state = "ended,0,-,-,-,0";
		bool anew = false;
		since_read = [&]() {
			ring_state = "rings,100,-,-,-,0";
			anew = v.ring(true);
		};
		v.read_rings();
		CHECK(read(v) && anew && v.rings() && v.status() == "phone: It rings.",
		      qPrintable("made to ring anew, the end of the last one was said of it: " + v.status()));
		CHECK(v.ring(false), "fixture: stopped again");
		/* ENDED SINCE ITS BUTTON SAID "Stop it ringing": it stops, and starts none. */
		CHECK(v.ring(true) && ring && ring->text() == "Stop it ringing", "fixture: it rings, and may be stopped");
		ring_state = "asking,0,-,-,-,0";

		/* A NODE THAT TAKES ITS TIME: how it rings is read each second and a half, and the window
		 * moves meanwhile. A program whose ask may be called on any thread. */
		{
			QTimer beat;
			QElapsedTimer since, waited;
			qint64 longest = 0;

			v.ask_from_threads(true);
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
			while ((slow_asks < 2 || v.reading()) && waited.elapsed() < 30000)
				app.processEvents(QEventLoop::AllEvents, 20);
			slow_ms = 0;
			printf("hosts: a node that takes 1500 ms an answer, asked %d times: the window stood still for %lld ms at most\n",
			       slow_asks.load(), (long long)longest);
			CHECK(slow_asks >= 2 && !slow_in_window, "the window stood still while it was read how a device rings");
			CHECK(v.ring(false), "fixture: stopped");
			v.ask_from_threads(false);
			(void)read(v);
		}

		/* MARKED LOST OR TAKEN OUT, it says so, by the name it had. */
		phone_out = 1;
		CHECK(v.refresh() && v.rows().value(0).startsWith("phone | 0a0a") && v.rows().value(0).endsWith("taken out or lost"),
		      qPrintable("one taken out is nameless, or not said to be: " + v.rows().join(" / ")));
		phone_out = 0;
		CHECK(v.refresh() && v.rows().value(0).endsWith("yes"), "back again, it is not");

		/* TWO OF ONE NAME: what is done, is done to the one chosen. */
		twins = 1;
		fzn_hosts_view w(node, nullptr);
		CHECK(w.refresh() && w.rows().value(1).startsWith("phone | 0b0b"), "fixture: two of one name");
		w.select(1);
		CHECK(w.make_admin() && !strcmp(last, "grant admin " DESK), qPrintable(QString("another of the same name was put in charge: %1").arg(last)));
		w.select(1);
		w.set_address_text("198.51.100.7:4000");
		CHECK(w.set_address() && !strcmp(last, "set setting host=" DESK " net/address 198.51.100.7 4000"),
		      qPrintable(QString("the address was set of another of the same name: %1").arg(last)));
		twins = 0;
	}

	/* OVER SSH, sec 1893: set for the chosen host by its key, no option to ssh asked, and
	 * ended by an empty field. */
	v.select(0);
	v.set_ssh_text(" me@jump   desk.lan ");
	CHECK(v.set_ssh() && QByteArray(last).startsWith("set setting host net/ssh/0a0a") && QByteArray(last).endsWith(" me@jump desk.lan")
	              && v.status().contains("through me@jump"),
	      "a way over ssh was not asked for the chosen host");
	v.set_ssh_text("-oProxyCommand=x desk");
	CHECK(!v.set_ssh() && QByteArray(last).startsWith("set setting host net/ssh/") && !QByteArray(last).contains("Proxy"),
	      "an option to ssh was asked for");
	v.set_ssh_text("");
	CHECK(v.set_ssh() && QByteArray(last).startsWith("remove setting host net/ssh/0a0a") && v.status().contains("not over ssh"),
	      "an empty field did not end the way over ssh");

	/* ITS MACHINE'S OWN, sec 1900: said of the host chosen, read as it stands, and put back
	 * where the node refuses. */
	v.select(0);
	CHECK(!v.machine_own() && v.set_machine_own(true) && machine_own == 1 && v.machine_own()
	              && QByteArray(last).startsWith("set setting host=0a0a") && QByteArray(last).endsWith(" host/machine-own on"),
	      "the host chosen was not said to be its machine's own");
	v.select(0);
	CHECK(v.machine_own(), "what stands was not read for the host chosen");
	machine_own = 2;
	/* BY A PRESS, which turns the box before anything is asked. */
	for (QCheckBox *box : v.findChildren<QCheckBox *>())
		if (box->text().startsWith("It is its machine's own")) {
			box->setEnabled(true);
			box->click();
		}
	CHECK(v.machine_own() && v.status() == "only one in charge may", "a refusal left the box as though it were done");
	/* AND KEPT AS A FALLBACK, sec 1939: offered only while it is its machine's own, read from who
	 * is in charge, and put back where the node refuses. */
	machine_own = 1;
	v.select(0);
	CHECK(v.fallback_shown() && !v.fallback_checked(), "a machine's own host is not offered as a fallback, or is one");
	CHECK(v.set_fallback(true) && fallback == 1 && v.fallback_checked() && v.status().contains("stands in"),
	      "the host chosen was not put in as a fallback");
	v.select(0);
	CHECK(v.fallback_checked(), "a fallback was not read from who is in charge");
	fallback_waits = 1;
	CHECK(v.set_fallback(false) && fallback == 1 && v.fallback_checked() && v.status().startsWith("Your vote is in")
	              && v.status().contains("1 more") && !v.status().contains("for nobody"),
	      "a fallback signed out here and standing still was said to stand in for nobody");
	fallback_waits = 0;
	CHECK(v.set_fallback(false) && fallback == 0 && !v.fallback_checked() && v.status().contains("for nobody"),
	      "a fallback was not taken out");
	fallback = 2;
	CHECK(!v.set_fallback(true) && !v.fallback_checked() && v.status() == "this device is not in charge",
	      "a refusal left the box as though it were done");
	fallback = 0;
	CHECK(v.set_machine_own(false) && machine_own == 0 && !v.machine_own() && v.status().contains("device of yours again"),
	      "it was not taken back");
	v.select(0);
	CHECK(!v.fallback_shown(), "a device of one's own is offered as a fallback");

	/* A BACKUP, sec 1133: where said, how much said; a refusal in the node's
	 * words; no directory, nothing asked. */
	CHECK(v.back_up("/tmp/fzn-hosts-backup-test") && !strcmp(last, "put backup /tmp/fzn-hosts-backup-test")
	              && v.status().startsWith("Backed up: 3 files"),
	      "the backup was not asked into the directory given, or not said");
	CHECK(!v.back_up("/tmp") && v.status() == "the directory is not empty",
	      "a refused backup lost the node's words");
	last[0] = '\0';
	CHECK(!v.back_up("  ") && !last[0] && v.status().startsWith("Say which empty directory"),
	      "a backup with no directory was asked, or not said why");

	/* IN ONE FILE, sec 1761: where the person chose, for nobody else on this
	 * machine, over what they agreed to lose; and nothing left elsewhere. */
	{
		QTemporaryDir dir;
		const QString to = dir.filePath("mine.fzb");
		const QStringList pattern("backup-*");
		const QDir cache(QStandardPaths::writableLocation(QStandardPaths::CacheLocation));
		QFile kept(to);

		CHECK(v.refresh() && v.backed_up() == "This device has never been backed up.", "no word of no backup");
		last[0] = '\0';
		CHECK(!v.back_up_to(to, "short", "short") && v.status().startsWith("A passphrase of 10")
		              && !v.back_up_to(to, "correct horse", "correct house") && v.status() == "The two passphrases differ."
		              && !last[0] && !kept.exists(),
		      "a short passphrase, or one mistyped, sealed a backup");
		CHECK(kept.open(QIODevice::WriteOnly) && kept.write("an older one, longer") > 0, "fixture: a file there");
		kept.close();
		CHECK(ended(v, v.back_up_to(to, "correct horse", "correct horse")) && strstr(last, " correct%20horse")
		              && kept.open(QIODevice::ReadOnly) && kept.readAll() == "sealed"
		              && !(kept.permissions() & (QFileDevice::ReadGroup | QFileDevice::ReadOther)),
		      "the backup is not where it was asked for, or others can read it");
		kept.close();
		/* BESIDE IT, sec 2192: the disk need not have room for it twice. */
		CHECK(QFileInfo(backup_beside).canonicalFilePath() == QFileInfo(dir.path()).canonicalFilePath()
		              && QDir(dir.path()).entryList(QDir::Files | QDir::Hidden) == QStringList("mine.fzb") && !not_kept,
		      "a backup went by way of another disk, or left something beside it");
		CHECK(cache.entryList(pattern).isEmpty(), "a copy of every key was left in the cache");
		CHECK(v.backed_up() == "Last backed up 2026-12-09.", "when it was backed up is not said");
		backup_refused = 1;
		CHECK(!ended(v, v.back_up_to(to, "correct horse", "correct horse")) && v.status().contains("is there room")
		              && kept.open(QIODevice::ReadOnly) && kept.readAll() == "sealed",
		      "a backup refused took the last one away, or did not say why");
		kept.close();
		backup_refused = 0;
		/* A PHONE'S PICKER, its file read by way of one of the app's. */
		fzn_stage_force(true);
		CHECK(ended(v, v.restore_from(to, "correct horse")) && restored_read == "sealed"
		              && !strstr(last, "mine.fzb") && v.status().startsWith("Restored."),
		      "a picked file was not staged for the node, or not restored");
		/* WHAT IS NOT IN IT, sec 2192, with its day: nothing else shows that anything is missing. */
		{
			bool said = false;
			for (QLabel *l : v.findChildren<QLabel *>())
				said |= l->text().contains("as it was on") && l->text().contains("They are not lost")
				        && l->text().contains(QLocale().toString(QDateTime::fromSecsSinceEpoch(1796774400), QLocale::ShortFormat))
				        && l->text().contains("they show up in Contacts as asking");
			CHECK(said, "a restore did not say of when it is, and what is not in it");
			/* AND THAT IT ANSWERS AGAIN only once it does, as the other. */
			QElapsedTimer t;
			for (t.start(); t.elapsed() < 2500;)
				QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
			CHECK(!v.status().contains("answers again"), "a restored device was said to answer before it did");
			answers_as_other = 1;
			for (t.start(); t.elapsed() < 10000 && !v.status().contains("answers again");)
				QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
			CHECK(v.status().contains("answers again"), "a restored device that answers was not said to");
			answers_as_other = 0;
		}
		fzn_stage_force(false);
		/* INTO A PICKED NAME WITH BRACKETS, AND BACK, sec 2015: one QFile
		 * cannot open, a phone's resolver can -- the seam stands in for
		 * it. The backup was made and could not be put there. */
		{
			const QString uri = QStringLiteral("content://com.android.externalstorage.documents/document/"
			                                   "primary%3ADownload%2Fmine%20%281%29.fzb");
			const QString real = dir.filePath("real (1).fzb");
			fzn_picked_opener() = [&uri, &real](QFile &file, QIODevice::OpenMode mode) {
				if (file.fileName() != uri)
					return false;
				const int fd = ::open(real.toUtf8().constData(),
				                      (mode & QIODevice::WriteOnly) ? O_WRONLY | O_CREAT | O_TRUNC : O_RDONLY, 0600);
				return fd >= 0 && file.open(fd, mode, QFileDevice::AutoCloseHandle);
			};
			QFile put(real);
			CHECK(ended(v, v.back_up_to(uri, "correct horse", "correct horse")) && put.open(QIODevice::ReadOnly)
			              && put.readAll() == "sealed",
			      "a backup into a picked name with brackets was not put there");
			restored_read.clear();
			CHECK(ended(v, v.restore_from(uri, "correct horse")) && restored_read == "sealed" && v.status().startsWith("Restored."),
			      "a backup picked by a name with brackets could not be read");
			fzn_picked_opener() = nullptr;
			CHECK(cache.entryList(pattern).isEmpty() && cache.entryList(QStringList("restore-*")).isEmpty(),
			      "a picked file's copy, with every key, was left in the cache");
			/* A FAILED RUN'S copies would fail the next one for nothing. */
			for (const QString &left : cache.entryList(pattern))
				(void)QFile::remove(cache.filePath(left));
		}
		CHECK(!ended(v, v.restore_from(dir.filePath("none"), "correct horse")) && v.status() == "that is not a backup",
		      "a refused restore lost the node's words");
		/* THE WINDOW GOES ON, sec 2192: nothing was asked of the node by the time the press
		 * is over, and another is not begun beside it. */
		{
			last[0] = '\0';
			const bool begun = v.back_up_to(to, "correct horse", "correct horse");
			CHECK(begun && !last[0] && v.backup_under_way() && !v.restore_from(to, "correct horse")
			              && v.status().contains("under way"),
			      "a backup held the window, or a restore was begun beside it");
			CHECK(ended(v, begun), "it was not made after all");
		}
		/* WHOLE, AND NOT PUT WHERE IT WAS ASKED FOR: no backup the person has, and the node told. */
		not_kept = 0;
		(void)QDir(dir.path()).mkpath("taken/inside");
		const QStringList held = QDir(dir.path()).entryList(QDir::Files | QDir::Hidden);
		CHECK(!ended(v, v.back_up_to(dir.filePath("taken"), "correct horse", "correct horse")) && not_kept == 1
		              && v.status().contains("could not be put there")
		              && QDir(dir.path()).entryList(QDir::Files | QDir::Hidden) == held,
		      "a backup that was not put there was counted as one, or left behind");
	}

	/* A RESTORE BESIDE A THIEF, sec 2035: the first press says what it is not for and offers
	 * joining instead, where the host program gives a way there; the second goes on. */
	{
		int went = 0;

		v.on_join_instead([&went]() { went++; });
		CHECK(!v.restore_pressed() && v.status().contains("Press Restore again") && v.join_instead_shown(),
		      "a restore went on at the first press, or offered no join instead");
		bool said = false;
		for (QLabel *l : v.findChildren<QLabel *>())
			said |= l->text().contains("lost or stolen") && l->text().contains("join this device instead")
			        && l->text().contains("under Devices");
		CHECK(said, "the first press did not say what a restore is not for, and where to join");
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Join this device instead")
				b->click();
		CHECK(went == 1, "Join this device instead went nowhere");
		CHECK(v.restore_pressed(), "a restore did not go on at the second press");
		CHECK(!v.restore_pressed(), "a third press went on without saying it again");
	}

	/* THE WAY OUT AFTER ONE, sec 2035: everything handed to the host chosen, said done only
	 * once it lacks nothing; one not in charge said so. */
	{
		v.select(0);
		hand_asks = 0;
		hand_lacking_looks = 2;
		CHECK(v.hand_over() && hand_asks == 1 && v.hand_over_key() == PHONE && v.status().contains("Do not take"),
		      "a hand-over was not asked of the host chosen");
		CHECK(v.poll_hand_over() == 0 && v.status().contains("still lacks 2 thing(s)") && v.status().contains("Do not take"),
		      "what it still lacks was not said, or it was said done");
		CHECK(v.poll_hand_over() == 0 && hand_asks >= 2, "a hand-over lacking something was not asked again");
		CHECK(v.poll_hand_over() == 1 && v.status().startsWith("phone holds everything")
		              && v.status().contains("take this device out there"),
		      "a hand-over with nothing lacking was not said done, and what next");
		hand_not_in_charge = 1;
		CHECK(v.hand_over() && v.poll_hand_over() == -1 && v.status().contains("put it in charge first"),
		      "a host not in charge was not said so");
		hand_not_in_charge = 0;
		/* ANOTHER DEVICE HAS EVERYTHING, asked about from elsewhere since (sec 2189). */
		hand_other = 1;
		CHECK(v.hand_over() && v.poll_hand_over() == -1 && !v.status().contains("holds everything")
		              && v.status().contains("another device was asked about"),
		      "that another device holds everything was said of this one");
		hand_other = 0;
		/* FILES ALONE, which the other fetches only when asked there: said so, after three looks. */
		hand_files = 1;
		CHECK(v.hand_over() && v.poll_hand_over() == 0 && v.poll_hand_over() == 0 && v.poll_hand_over() == -1
		              && v.status().contains("not 1 file(s) only this device holds"),
		      "a hand-over lacking files alone was not said so");
		hand_files = 0;
		/* ANOTHER ASKED ABOUT from elsewhere first: waited for, and nothing is wrong. */
		hand_busy = 2;
		CHECK(v.hand_over() && v.poll_hand_over() == 0 && v.poll_hand_over() == 0 && v.poll_hand_over() == 1
		              && v.status().startsWith("phone holds everything"),
		      "a hand-over was given up as another device was asked about");
	}

	/* A PERSON'S BUTTON, sec 1931: at the second press, said with who pressed it, and taken back. */
	{
		CHECK(v.refresh() && v.halted().isEmpty(), "halted where nothing is");
		CHECK(!v.halt() && !halted_by_desk && v.status().startsWith("Press again"), "halted at the first press");
		CHECK(v.halt() && halted_by_desk && v.halted().startsWith("Everything is halted, by "), "the halt is not said");
		CHECK(v.unhalt() && !halted_by_desk && v.halted().isEmpty(), "the halt is not taken back");
		CHECK(!v.unhalt() && v.status().contains("no halt this device pressed"), "why a halt is not taken back is not said");
		CHECK(v.two_shown() && !v.two_checked(), "with four in charge, two to change it is not offered, or is on");
		CHECK(v.set_two(true) && trusted_k == 2 && v.two_checked() && v.status().contains("take two"),
		      "two to change who is in charge was not asked, or not shown");
		CHECK(v.set_two(false) && trusted_k == 1 && !v.two_checked(), "one again was not asked");
		CHECK(v.make_secret() && v.secret_said().contains("tabek moril sudak"), "the secret's words are not shown as made");
		v.read_secret();
		CHECK(v.secret_said().contains("tabek moril sudak"), "the words went from the screen while they are being made");
		/* STOPPED FROM ELSEWHERE and another begun, sec 2189: its end is not these words'. */
		secret_work = 2;
		v.read_secret();
		CHECK(!v.secret_said().contains("tabek") && v.secret_said().contains("they open nothing"),
		      "the words stay on the screen as good while another secret is made in their place");
		secret_state = 4;
		v.read_secret();
		CHECK(v.secret_said().contains("they open nothing") && !v.secret_said().contains("is made"),
		      "another secret's end was said of the words shown here");
		CHECK(v.make_secret() && v.secret_said().contains("tabek moril sudak"), "a secret made anew is not shown");
		secret_state = 4;
		v.read_secret();
		CHECK(v.secret_said().contains("is made"), "the secret's own end is not said");
		CHECK(!v.use_secret("tabek moril sudax") && v.status().contains("letter of the secret is wrong"),
		      "why the words were refused is not said");
		CHECK(v.use_secret("  tabek moril sudak ") && v.secret_said().contains("50%"), "how far the opening is, is not said");
		secret_state = 3;
		v.read_secret();
		CHECK(v.secret_said().contains("open") && !v.secret_said().contains("tabek"), "what came of it is not said, or the words stay");
	}

	/* A SPARE, sec 1870: on the screen in fours until it is written down, and no longer. */
	{
		/* NOT ANSWERED FOR, sec 2028: the node may have made one nobody saw, which
		 * is no spare anybody has -- not counted, said, and taken out. */
		spare_silent = 1;
		CHECK(!v.make_spare() && v.spare_shown().isEmpty() && v.status().contains("may have made"),
		      "a spare the node did not answer for was not said to be maybe made");
		spare_silent = 0;
		CHECK(!v.spares().startsWith("You have 1") && v.spares().contains("nobody saw") && v.spare_unseen(),
		      "a spare nobody saw was counted as one the person has, or not offered to be taken out");
		last[0] = '\0';
		CHECK(v.take_out_unseen_spare() && !strcmp(last, "remove root " DESK) && v.spares() == "You have no spare."
		              && !v.spare_unseen() && v.status().contains("counts no more"),
		      "the spare nobody saw was not taken out");
		spare_refused = 1;
		CHECK(!v.make_spare() && v.spare_shown().isEmpty() && v.status().contains("not in charge"), "a spare refused is shown, or why is not");
		spare_refused = 0;
		/* NOT COUNTED UNTIL WRITTEN DOWN, sec 2028: "You have 1 spare" of one still on
		 * the screen was one nobody might ever write down. */
		CHECK(v.spares() == "You have no spare." && v.make_spare() && !v.spares().contains("made 2026-12-09")
		              && v.spares().contains("once you have written it down"),
		      "a spare not yet written down was counted as had");
		/* IT ONLY TAKES OUT, said where it is made (fuzzypickles, the day something goes wrong, item 5). */
		CHECK(v.status().contains("puts none in charge"), "making a spare did not say it puts nobody in charge");
		{
			bool said = false;
			for (QLabel *l : v.findChildren<QLabel *>())
				said = said || (l->text().startsWith("A spare is") && l->text().contains("puts none in charge"));
			CHECK(said, "beside the spare, nothing says it puts nobody in charge");
		}
		CHECK(v.spare_shown().startsWith("FZS1:\nABCD EFGH IJKL MNOP\n") && QString(v.spare_shown()).remove(' ').remove('\n') == SPARE,
		      "a spare is not shown whole, in fours");
		QString typed = v.spare_shown();
		v.spare_written();
		CHECK(v.spare_shown().isEmpty() && v.status().contains("nowhere else"), "a spare written down stays on the screen");
		CHECK(v.spares().contains("made 2026-12-09"), "that there is a spare is not said once it is written down");
		/* SHOWN WHOLE, and the count read again once written down
		 * (fuzzypickles' window walk). */
		{
			QPlainTextEdit *box = nullptr;
			for (QPlainTextEdit *e : v.findChildren<QPlainTextEdit *>())
				if (e->accessibleName() == "The spare to write down")
					box = e;
			spare_made = 0;
			spare_late = 1;
			for (QCheckBox *more : v.findChildren<QCheckBox *>())
				if (more->text() == "More choices" && !more->isChecked())
					more->click();
			v.open_part(1);
			v.resize(400, 1600);
			v.show();
			const bool made = v.make_spare() && v.spares() == "You have no spare.";
			QApplication::processEvents();
			const int lines = box ? box->document()->blockCount() : 0;
			const bool whole = box && lines >= 5 && box->verticalScrollBar()->maximum() == 0
			                   && box->viewport()->height() >= lines * box->fontMetrics().lineSpacing();
			spare_late = 0;
			v.spare_written();
			CHECK(made && whole && v.spares().contains("made 2026-12-09"),
			      "a spare was cut in its box, or the count was not read again once it was written down");
			for (QCheckBox *more : v.findChildren<QCheckBox *>())
				if (more->text() == "More choices" && more->isChecked())
					more->click();
			v.hide();
		}
		CHECK(v.use_spare(typed) && !strcmp(last, "put spare " SPARE) && v.status().contains("for 10 minute"), "a spare typed as it was written is not used");
		/* THE ANSWER UNDER USE IT (fuzzypickles' window walk), not at the
		 * page's foot. */
		{
			QLabel *said = nullptr;
			for (QLabel *l : v.findChildren<QLabel *>())
				if (l->accessibleName() == "What the spare came to")
					said = l;
			CHECK(said && said->text() == v.status() && !said->isHidden(), "what Use it came to was not said under it");
		}
		/* IN HAND, and put away sooner (fuzzypickles, 20261223T1358Z). */
		CHECK(v.spare_held(), "a spare in hand is not offered to be put away");
		CHECK(v.put_spare_away() && !strcmp(last, "remove spare") && !v.spare_held() && v.status().contains("no more"),
		      "the spare in hand was not put away");
		last[0] = '\0';
		CHECK(!v.use_spare(typed.replace('Q', 'R')) && v.status().contains("read it again") && !v.use_spare(" ") && v.status().startsWith("Type the spare"),
		      "a spare typed wrong, or none, is not said to be");
	}

	/* REMEMBERED AT THE NODE, sec 2055: a spare shown in a window closed before
	 * "I have written it down" is not counted in the next, which offers to say it
	 * is written down or to take it out; one said written down counts in every
	 * window after. */
	{
		const QByteArray mark = QByteArray(DESK).left(32);

		CHECK(spare_marks.value(mark) == "written", "a spare said written down was not marked so at the node");
		{
			fzn_hosts_view again(node, nullptr);
			CHECK(again.refresh() && again.spares().contains("made 2026-12-09") && !again.spare_unsaid(),
			      "a spare written down was not counted in a window opened afterwards");
		}
		{
			fzn_hosts_view shown(node, nullptr);
			CHECK(shown.make_spare() && spare_marks.value(mark) == "shown",
			      "a spare shown was not marked shown at the node");
		}
		fzn_hosts_view next(node, nullptr);
		CHECK(next.refresh() && !next.spares().contains("made 2026-12-09") && next.spares().contains("never said to be written down")
		              && next.spare_unsaid(),
		      "a spare shown in a window closed before it was written down counted at the next start");
		bool offered = false;
		for (QPushButton *b : next.findChildren<QPushButton *>())
			offered = offered || (b->text() == "I have written it down" && !b->isHidden());
		CHECK(offered, "a spare shown before was not offered to be said written down");
		/* NOT KEPT: said, and asked again. */
		spare_mark_refused = 1;
		next.spare_written();
		spare_mark_refused = 0;
		CHECK(spare_marks.value(mark) == "shown" && next.status().contains("asked again") && next.spare_unsaid(),
		      "a mark the node did not keep was not said, or the spare was taken as written down");
		next.spare_written();
		CHECK(spare_marks.value(mark) == "written" && next.spares().contains("made 2026-12-09") && !next.spare_unsaid(),
		      "a spare shown before and said written down was not counted");
		/* NOT ON PAPER: taken out, as one nobody saw. */
		spare_marks.insert(mark, "shown");
		CHECK(next.refresh() && next.spare_unsaid(), "a spare marked shown was not read so");
		last[0] = '\0';
		CHECK(next.take_out_unseen_spare() && !strcmp(last, "remove root " DESK) && !next.spare_unsaid()
		              && next.status().contains("not written down counts no more"),
		      "a spare shown before and not written down was not taken out");
		spare_marks.clear();
	}

	/* ADMIN, sec 1157: the phone made an admin and its chain shown; whom this
	 * host granted, named as its hosts, one no longer a host by its key and
	 * revoked; a chain given to this host applied, and a bad one refused. */
	CHECK(v.refresh() && v.granted().isEmpty(), "a host that granted nothing listed a grant");
	v.select(0);
	CHECK(!v.chain_drawn(), "a code was drawn before any chain was granted");
	CHECK(v.make_admin() && v.granted_chain() == "h1 aaaa bbbb cccc" && v.status().contains("phone is granted admin")
	              && v.granted() == QStringList({ "admin to phone, never lapsing",
	                                              "admin to 0000000000000000, never lapsing, revoked as far as this "
	                                              "host has heard" }),
	      "a host made an admin did not show its chain, or the grants were not named");
	CHECK(v.chain_drawn(), "the chain granted was not drawn as a code to scan (sec 1554)");
	/* EVERY AUTHORITY ISSUED (sec 1542): a share grant, lapsed, said with
	 * its date; a read that fails said so, not as none. */
	granted = 2;
	CHECK(v.refresh() && v.granted().size() == 1 && v.granted().value(0).startsWith("share to phone, lapsed 20"),
	      "a grant of another capability, lapsed, was not listed with its date");
	granted = 3;
	CHECK(v.refresh() && v.granted().isEmpty(), "fixture: the grants unread");
	{
		bool said = false;
		for (QLabel *l : v.findChildren<QLabel *>())
			said = said || l->text().startsWith("What this host has granted could not be read");
		CHECK(said, "a failed read of the grants was shown as none");
	}
	granted = 1;
	/* BACKUP, RESET AND A CHAIN TAKEN, under More choices (sec 1705); a
	 * chain the host sets opens them. */
	{
		QPushButton *back_up = nullptr, *apply = nullptr;
		QCheckBox *more = v.findChild<QCheckBox *>();

		for (QPushButton *b : v.findChildren<QPushButton *>()) {
			if (b->text().startsWith("Back up to"))
				back_up = b;
			if (b->text() == "Apply")
				apply = b;
		}
		CHECK(back_up && apply && more && !back_up->isVisibleTo(&v) && !apply->isVisibleTo(&v)
		              && more->isVisibleTo(&v),
		      "backup or a chain's Apply on the first screen, or no More choices");
		v.set_chain_text("h1 dddd eeee");
		CHECK(more && more->isChecked() && apply && apply->isVisibleTo(&v), "a chain set by the host left its Apply hidden");
		/* IN PARTS, sec 2155: backing up first, and open as More choices is
		 * opened; one at a time; each named whether open or not. */
		{
			fzn_hosts_view fresh(node, nullptr);
			QCheckBox *all = fresh.findChild<QCheckBox *>();
			const auto shown = [&fresh](const char *text) {
				for (QPushButton *b : fresh.findChildren<QPushButton *>())
					if (b->text().startsWith(text))
						return b->isVisibleTo(&fresh);
				return false;
			};

			fresh.resize(320, 800);
			CHECK(fresh.part_names().size() == 7 && fresh.part_names().first().startsWith("Back up")
			              && fresh.part_names().last().startsWith("Reset"),
			      "More choices was not in parts, backing up first and resetting last");
			if (all)
				all->setChecked(true);
			CHECK(all && fresh.part_open() == 0 && shown("Back up to") && !shown("Make a spare") && !shown("Reset this host"),
			      "More choices did not open on backing up alone");
			for (int i = 0; i < fresh.part_names().size(); i++) {
				QPushButton *name = nullptr;

				for (QPushButton *b : fresh.findChildren<QPushButton *>())
					if (b->isCheckable() && b->accessibleName() == fresh.part_names().at(i))
						name = b;
				if (name && fresh.part_open() != i)
					name->click();
				CHECK(name && name->isVisibleTo(&fresh) && fresh.part_open() == i && fresh.minimumSizeHint().width() <= 320,
				      "a part did not open from its name, or is wider than a cover screen");
				fzn_test_shot(&fresh, qPrintable(QStringLiteral("hosts_view_part_%1").arg(i)));
			}
			CHECK(!shown("Back up to") && shown("Reset this host"), "a part opened left the one before it open");
			fresh.open_part(-1);
			CHECK(fresh.part_open() < 0 && !shown("Reset this host"), "a part could not be closed");
		}
	}
	/* TOLD THE HOST (sec 1553): the outcome to its log, and the authority
	 * changed. */
	QStringList logged;
	int changed = 0;
	v.on_log([&logged](const QString &line) { logged << line; });
	v.on_capabilities_changed([&changed]() { changed++; });
	CHECK(v.apply_chain() && v.status().startsWith("Applied"), "a chain given to this host was not applied");
	CHECK(changed == 1 && !logged.isEmpty() && logged.last().startsWith("Applied"),
	      "the host was not told the chain applied, in its log and as authority changed");
	v.on_log(nullptr);
	v.on_capabilities_changed(nullptr);
	v.set_chain_text("h1 ffff");
	CHECK(!v.apply_chain() && v.status() == "that chain does not verify", "a bad chain was not refused in the node's words");
	v.set_chain_text("");
	CHECK(!v.apply_chain(), "an empty chain was applied");

	/* LEAVING THE ESTATE, sec 2256: behind the same name; what is only here said first, and
	 * let go of only on another press. */
	{
		const auto over = [&v] {
			for (int i = 0; i < 100 && v.leaving(); i++) {
				QEventLoop wait;

				QTimer::singleShot(50, &wait, &QEventLoop::quit);
				wait.exec();
			}
			return !v.leaving();
		};
		const auto button = [&v](const char *text) {
			for (QPushButton *b : v.findChildren<QPushButton *>())
				if (b->text() == text)
					return b;
			return (QPushButton *)nullptr;
		};

		CHECK(v.refresh() && button("Leave my hosts") && !button("Leave my hosts")->isEnabled(),
		      "leaving was offered before the name was typed");
		v.set_reset_text("des");
		CHECK(!v.leave_estate() && !leave_state && v.status().contains("Type this host's name"),
		      "leaving went ahead on part of the host's name");
		v.set_reset_text("desk");
		leave_lacks = 1;
		CHECK(button("Leave my hosts")->isEnabled() && v.leave_estate() && over() && !leaves && !leaves_anyway
		              && v.status().contains("only here -- 1 files") && button("Leave without them"),
		      "what is only here was not said, or was let go of unasked");
		CHECK(v.leave_estate() && over() && leaves_anyway == 1 && !leaves && v.status().contains("has left your others"),
		      "leaving without it was not done and said");
		leave_lacks = 0;
		v.set_reset_text("desk");
		CHECK(button("Leave my hosts") && v.leave_estate() && over() && leaves == 1 && leaves_anyway == 1
		              && v.status().contains("has left your others"),
		      "leaving, with nothing only here, was not done and said");
		leave_state = nullptr;
	}

	/* RESET, sec 1215: not until the host's name is typed in full; then
	 * its keys wiped and its node stopped, said. */
	{
		QPushButton *reset = nullptr;

		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Reset this host")
				reset = b;
		CHECK(v.refresh() && v.reset_phrase() == "desk" && reset && !reset->isEnabled(),
		      "the reset was offered before anything was typed, or its phrase was not the host's name");
		v.set_reset_text("des");
		CHECK(!reset->isEnabled() && !v.reset_host() && !resets && v.status().contains("Type this host's name"),
		      "a reset went ahead on part of the host's name");
		v.set_reset_text("Desk");
		CHECK(!reset->isEnabled() && !v.reset_host() && !resets, "a reset went ahead on the name in another case");
		v.set_reset_text("desk");
		CHECK(reset->isEnabled() && v.reset_host() && resets == 1
		              && v.status() == "This host was reset: 12 files wiped, and its node has stopped.",
		      "the reset, its name typed in full, was not done and said");
	}

	silent = 1;
	CHECK(!v.refresh() && v.status() == "The node did not answer.", "a silent node was not said so");

	/* NO WIDER THAN A 320 px SCREEN, sec 1503: a phone's cover screen. */
	CHECK(v.minimumSizeHint().width() <= 320, "the view is wider than a 320 px cover screen");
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
	/* AN ACT's ANSWER UNDER THE ACT, sec 1731: Rename at the top answered
	 * under its row, above the hosts' table, not at the foot; Refresh,
	 * lower, answered under its own. */
	{
		auto *t = v.findChild<QTableWidget *>();
		QPushButton *rename = nullptr, *refresh = nullptr;
		QLabel *said = nullptr;

		for (QPushButton *b : v.findChildren<QPushButton *>()) {
			if (b->text() == "Rename")
				rename = b;
			if (b->text() == "Refresh")
				refresh = b;
		}
		v.resize(320, 1400);
		v.show();
		if (rename)
			rename->click();
		app.processEvents();
		for (QLabel *l : v.findChildren<QLabel *>())
			if (!v.status().isEmpty() && l->text() == v.status())
				said = l;
		CHECK(rename && t && said && said->y() > rename->y() && said->y() < t->y(),
		      "Rename's answer was not under its row, above the hosts");
		if (refresh)
			refresh->click();
		app.processEvents();
		CHECK(refresh && said && t && said->y() > refresh->y() && said->y() > t->y(),
		      "Refresh's answer did not follow it below the hosts");
		/* AND RETURN IN THE NAME's BOX, the same act by the keyboard. */
		{
			QLineEdit *name = nullptr;

			for (QLineEdit *e : v.findChildren<QLineEdit *>())
				if (rename && e->y() == rename->y())
					name = e;
			if (name)
				Q_EMIT name->returnPressed();
			app.processEvents();
			CHECK(name && said && t && said->y() > rename->y() && said->y() < t->y(),
			      "Return in the name's box was not answered under its row");
		}
		/* A BUTTON STAYS PUT UNDER THE FINGER (fuzzypickles' walk,
		 * 20261224T0251Z): the line moved at the press, so Refresh rose by
		 * the line's height before its release, which then fell on
		 * nothing. It moves once the act is done. */
		{
			const QPoint mid = refresh ? refresh->rect().center() : QPoint();
			const int before = refresh ? refresh->y() : -1;
			QMouseEvent down(QEvent::MouseButtonPress, mid, refresh ? refresh->mapToGlobal(mid) : mid,
			                 Qt::LeftButton, Qt::LeftButton, Qt::NoModifier);
			QMouseEvent up(QEvent::MouseButtonRelease, mid, refresh ? refresh->mapToGlobal(mid) : mid,
			               Qt::LeftButton, Qt::NoButton, Qt::NoModifier);

			if (refresh)
				QApplication::sendEvent(refresh, &down);
			app.processEvents();
			CHECK(refresh && refresh->y() == before, "Refresh moved under the finger between its press and its release");
			if (refresh)
				QApplication::sendEvent(refresh, &up);
			app.processEvents();
			CHECK(refresh && said && t && said->y() > refresh->y() && said->y() > t->y(),
			      "Refresh's answer did not follow it once released");
		}
		v.hide();
	}
	hundreds(app);
	CHECK(0, "deliberate");
	failures--;
	fzn_test_shot(&v, "hosts_view");
	CHECK(fzn_test_past_phone(&v).isEmpty(), qPrintable("the devices is wider than a phone with large letters: " + fzn_test_past_phone(&v)));
	if (failures) {
		fprintf(stderr, "gui hosts_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui hosts_view_test: all %d checks passed\n", checks);
	return 0;
}
