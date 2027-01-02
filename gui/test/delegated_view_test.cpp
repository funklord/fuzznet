/*
 * delegated_view_test -- work any of a person's machines may do, sec 2212,
 * against a scripted node that answers in binary with the generated builders and
 * judges a statement's words by the node's own node/task.c: how each piece of
 * work stands, in words; the chosen one's statement in sentences and its plan;
 * done again and dropped; and the form, where nothing is filled in, each thing
 * left out is marked, what the node finds wrong stands at its field, and who
 * would do it is seen before anything is stated.
 *
 * With FZN_SHOT_DIR set it saves the view at 320, 400 and 1100 px.
 */

#include "../delegated_view.h"
#include "shot.h"

extern "C" {
#include "../../local/rpc.h"
#include "../../node/task.h"
#include "../../wire/cmd.h"
#include "../../wire/generated/tasks_local.h"
#include "../../wire/generated/tasks_local_build.h"
#include "../../wire/status.h"
}

#include <QApplication>
#include <QComboBox>
#include <QDateTime>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QRadioButton>
#include <QScrollArea>
#include <QTableWidget>

#include <algorithm>
#include <memory>
#include <stdio.h>
#include <string.h>
#include <string>
#include <vector>

static int checks, failures;

#define CHECK(cond, what)                                                                          \
	do {                                                                                       \
		checks++;                                                                          \
		if (!(cond)) {                                                                     \
			failures++;                                                                \
			fprintf(stderr, "  FAIL delegated_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                                  \
	} while (0)

#define MINUTE 60000ull

/* ----------------------------------------------------------------- the node */

struct machine {
	uint8_t first;
	const char *name, *facts;
	int there;
};
static std::vector<machine> machines = {
	{ 0xaa, "nas", "do.backup=1 do.thumbs=2 disk=900 system=linux power=mains memory=32000 free=810 name=nas", 1 },
	{ 0xbb, "laptop", "do.backup=1 disk=120 system=linux power=battery memory=16000 name=laptop", 1 },
	{ 0xcc, "tower", "do.backup=1 disk=400 system=linux power=mains memory=64000 name=tower", 0 },
	{ 0xdd, "phone", "disk=40 system=android power=battery memory=6000 room=two%20words name=phone", 1 },
	{ 0xee, "tv", "system=android power=mains name=tv", 1 },
};
static const uint8_t SELF = 0xbb;

struct kept {
	std::string name, text;
	int state;
	uint64_t since, next;
	uint8_t by;
	unsigned able, tried;
	std::string undone, said;
	uint8_t spent;
};
static std::vector<kept> tasks;

static int silent, refused;
static int lists, plans, siblings;
static std::string stated, stated_text, again_name, dropped, planned, planned_text;

struct framing {
	uint8_t *out;
	size_t cap, used;
};

static void frame_one(framing *f, const uint8_t *msg, size_t len)
{
	if (f->used + 2u + len > f->cap)
		return;
	f->out[f->used++] = (uint8_t)(len >> 8);
	f->out[f->used++] = (uint8_t)len;
	memcpy(f->out + f->used, msg, len);
	f->used += len;
}

static void status(framing *f, fzn_status_t code, const char *why)
{
	uint8_t s[FZN_STATUS_LEN_MAX];

	frame_one(f, s, fzn_status_write(s, sizeof(s), code, why));
}

static const uint8_t *bytes(const std::string &s) { return (const uint8_t *)s.data(); }

static void task_row(framing *f, const kept &t)
{
	static uint8_t row[8192], msg[8200];
	uint32_t row_len = 0, n = 0;
	uint8_t by[32] = { 0 };

	if (t.by)
		memset(by, t.by, sizeof(by));
	(void)fzn_tasks_local_task_row_build(row, sizeof(row), bytes(t.name), (uint32_t)t.name.size(), (uint8_t)t.state, 1, 1, t.since,
	                                     t.since, t.next, by, t.able, t.tried, bytes(t.undone), (uint32_t)t.undone.size(),
	                                     bytes(t.said), (uint32_t)t.said.size(), bytes(t.text), (uint32_t)t.text.size(), &row_len);
	(void)fzn_tasks_local_message_build_task_row(msg, sizeof(msg), (uint8_t)FZN_CMD_TASKS, row, row_len, &n);
	frame_one(f, msg, n);
}

static uint64_t begins; /* when what is planned is to be done, ms since 1970 */

static void place_row(framing *f, const machine &m, unsigned place, int spent, uint64_t after, const char *why)
{
	static uint8_t row[1024], msg[1040];
	uint32_t row_len = 0, n = 0;
	uint8_t key[32];

	memset(key, m.first, sizeof(key));
	(void)fzn_tasks_local_place_row_build(row, sizeof(row), key, place, (uint8_t)m.there, (uint8_t)spent, begins,
	                                      after, (const uint8_t *)why, (uint32_t)strlen(why), (const uint8_t *)m.facts, (uint32_t)strlen(m.facts), &row_len);
	(void)fzn_tasks_local_message_build_place_row(msg, sizeof(msg), (uint8_t)FZN_CMD_TASKS, row, row_len, &n);
	frame_one(f, msg, n);
}

/* THE WORDS REFUSED as node/tasks_binary.c refuses them: all that is wrong, and a STATUS. */
static void why_not(framing *f, const char *why)
{
	uint8_t row[1100], msg[1110];
	uint32_t row_len = 0, n = 0;

	(void)fzn_tasks_local_why_row_build(row, sizeof(row), (const uint8_t *)why, (uint32_t)strlen(why), &row_len);
	(void)fzn_tasks_local_message_build_why_row(msg, sizeof(msg), (uint8_t)FZN_CMD_TASKS, row, row_len, &n);
	frame_one(f, msg, n);
	status(f, FZN_STATUS_MALFORMED, "the words are not a task's");
}

/* WHO WOULD DO IT, by node/task.c's own judgement of the machines' facts. */
static void plan(framing *f, const fzn_task_t &t, uint8_t spent)
{
	std::vector<machine> may;
	std::vector<std::pair<machine, std::string>> may_not;
	uint64_t after = 0;
	unsigned place = 0;

	for (const machine &m : machines) {
		fzn_task_host_t h;
		char why[256] = "";

		memset(&h, 0, sizeof(h));
		h.facts = m.facts;
		if (fzn_task_may(&t, &h, why, sizeof(why)))
			may.push_back(m);
		else
			may_not.push_back({ m, why });
	}
	std::stable_sort(may.begin(), may.end(), [&t](const machine &a, const machine &b) {
		fzn_task_host_t x, y;

		memset(&x, 0, sizeof(x));
		memset(&y, 0, sizeof(y));
		x.facts = a.facts;
		y.facts = b.facts;
		return fzn_task_better(&t, &x, &y) < 0;
	});
	for (const machine &m : may) {
		place_row(f, m, ++place, m.first == spent, after, "");
		if (m.first != spent)
			after += m.there ? t.next_ms : t.wake_ms;
	}
	for (const auto &m : may_not)
		place_row(f, m.first, 0, 0, 0, m.second.c_str());
	status(f, FZN_STATUS_OK, NULL);
}

static int node_binary(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t cap, size_t *reply_len)
{
	framing f = { reply, cap, 0 };
	auto task = std::make_unique<fzn_task_t>();
	char why[1024] = "";
	std::string name, text;
	situ_msg_t m;
	situ_view_t v, b;

	(void)ctx;
	*reply_len = 0;
	if (silent)
		return FZN_RPC_ERR_SEND_FAILED;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (msg[0] != FZN_CMD_TASKS || fzn_tasks_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_tasks_local_message_validate(v) != SITU_OK) {
		status(&f, FZN_STATUS_MALFORMED, "not here");
		*reply_len = f.used;
		return 0;
	}
	const auto op = fzn_tasks_local_message_op_get(v);
	if (op == FZN_TASKS_LOCAL_OP_PLAN || op == FZN_TASKS_LOCAL_OP_STATE) {
		(void)(op == FZN_TASKS_LOCAL_OP_PLAN ? fzn_tasks_local_message_body_plan_view(v, &b)
		                                     : fzn_tasks_local_message_body_state_view(v, &b));
		name.assign((const char *)fzn_tasks_local_worded_name_ptr(b), fzn_tasks_local_worded_name_len(b));
		text.assign((const char *)fzn_tasks_local_worded_text_ptr(b), fzn_tasks_local_worded_text_len(b));
	} else if (op == FZN_TASKS_LOCAL_OP_AGAIN || op == FZN_TASKS_LOCAL_OP_DROP) {
		(void)(op == FZN_TASKS_LOCAL_OP_AGAIN ? fzn_tasks_local_message_body_again_view(v, &b)
		                                      : fzn_tasks_local_message_body_drop_view(v, &b));
		name.assign((const char *)fzn_tasks_local_named_name_ptr(b), fzn_tasks_local_named_name_len(b));
	}
	const auto had = std::find_if(tasks.begin(), tasks.end(), [&name](const kept &t) { return t.name == name; });
	if (op == FZN_TASKS_LOCAL_OP_LIST) {
		lists++;
		for (const kept &t : tasks)
			task_row(&f, t);
		status(&f, FZN_STATUS_OK, NULL);
	} else if (op == FZN_TASKS_LOCAL_OP_PLAN) {
		plans++;
		planned = name;
		planned_text = text;
		if (text.empty() && had == tasks.end())
			status(&f, FZN_STATUS_ERROR, "no such task");
		else if (!fzn_task_read(text.empty() ? had->text.data() : text.data(), text.empty() ? had->text.size() : text.size(),
		                        task.get(), why, sizeof(why)))
			why_not(&f, why);
		else
			plan(&f, *task, text.empty() ? had->spent : 0);
	} else if (refused) {
		status(&f, FZN_STATUS_DENIED, "only a device of yours may state work");
	} else if (op == FZN_TASKS_LOCAL_OP_STATE) {
		if (!fzn_task_read(text.data(), text.size(), task.get(), why, sizeof(why))) {
			why_not(&f, why);
		} else {
			stated = name;
			stated_text = text;
			if (had != tasks.end())
				tasks.erase(had);
			tasks.push_back({ name, text, FZN_RPC_TASK_OPEN, (uint64_t)QDateTime::currentMSecsSinceEpoch(), 0, 0, 3, 0, "", "", 0 });
			status(&f, FZN_STATUS_OK, NULL);
		}
	} else if (had == tasks.end()) {
		status(&f, FZN_STATUS_ERROR, "no such task");
	} else if (op == FZN_TASKS_LOCAL_OP_AGAIN) {
		again_name = name;
		if (had->state != FZN_RPC_TASK_WAITING)
			had->state = FZN_RPC_TASK_OPEN;
		status(&f, FZN_STATUS_OK, NULL);
	} else {
		dropped = name;
		tasks.erase(had);
		status(&f, FZN_STATUS_OK, NULL);
	}
	*reply_len = f.used;
	return 0;
}

static std::string key_of(uint8_t first)
{
	char two[3];
	std::string out;

	snprintf(two, sizeof(two), "%02x", first);
	for (int i = 0; i < 32; i++)
		out += two;
	return out;
}

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (silent)
		return 0;
	if (!strcmp(line, "list sibling 0")) {
		std::string out = "ok " + std::to_string(machines.size() - 1u) + " 0";

		siblings++;
		for (const machine &m : machines)
			if (m.first != SELF)
				out += " " + key_of(m.first) + ",-,1,0," + m.name;
		return (size_t)snprintf(reply, cap, "%s\n", out.c_str());
	}
	if (!strcmp(line, "get identity"))
		return (size_t)snprintf(reply, cap, "ok %s %s\n", key_of(SELF).c_str(), key_of(0x99).c_str());
	return (size_t)snprintf(reply, cap, "unsupported\n");
}

/* --------------------------------------------------------------- the person */

template <typename widget> static widget *by_name(QWidget *in, const QString &name)
{
	for (widget *w : in->findChildren<widget *>())
		if (w->accessibleName() == name)
			return w;
	fprintf(stderr, "  no %s\n", name.toUtf8().constData());
	return nullptr;
}

static QPushButton *button(QWidget *in, const QString &words)
{
	for (QPushButton *b : in->findChildren<QPushButton *>())
		if (b->text() == words)
			return b;
	fprintf(stderr, "  no button %s\n", words.toUtf8().constData());
	return nullptr;
}

/* Whether a label on the view says `words`, whole or as a part. */
static bool says(QWidget *in, const QString &words)
{
	for (QLabel *l : in->findChildren<QLabel *>())
		if (l->isVisibleTo(in) && l->text().contains(words))
			return true;
	return false;
}

static void pick(QWidget *in, const QString &name, const QString &option) { by_name<QRadioButton>(in, name + ": " + option)->click(); }

static void length(QWidget *in, const QString &name, const char *many, const char *unit)
{
	by_name<QLineEdit>(in, name + ": how many")->setText(many);
	auto *units = by_name<QComboBox>(in, name + ": seconds, minutes, hours or days");
	units->setCurrentIndex(units->findText(unit));
}

static void term(QWidget *in, const QString &name, const char *fact, const char *how, const char *value)
{
	auto *hows = by_name<QComboBox>(in, name + ": how it is to be");

	by_name<QComboBox>(in, name + ": which fact")->setEditText(fact);
	hows->setCurrentIndex(hows->findText(how));
	by_name<QComboBox>(in, name + ": the value")->setEditText(value);
}

/* THE VIEW PICTURED at each width, laid out for it, and left as it was: `narrow` or not. */
static void shots(fzn_delegated_view *v, const char *name, int tall, bool narrow = false)
{
	const char *dir = getenv("FZN_SHOT_DIR");
	const QSize was = v->size();
	const bool shown = v->isVisible();

	fzn_test_compact(v, name);
	if (!dir || !*dir)
		return;
	for (const int width : { 320, 400, 1100 }) {
		v->set_narrow(width < 600);
		v->resize(width, width < 600 ? tall : 720);
		v->show();
		QCoreApplication::processEvents();
		QCoreApplication::processEvents();
		(void)v->grab().save(QStringLiteral("%1/%2-%3.png").arg(QString::fromUtf8(dir), QString::fromUtf8(name)).arg(width));
	}
	v->set_narrow(narrow);
	if (!shown)
		v->hide();
	v->resize(was);
}

#define NAME_FIELD "What it is called"
#define DOES "What is done"
#define NEEDS "Which machines may do it"
#define BEST "Which of those is the best"
#define WAKE "Whether a better one that is off is waited for"
#define UNTIL "When it is too late to begin"
#define NEXT "How long each machine has to begin"
#define ALIVE "How long it may be silent while at it"
#define LONGEST "How long doing it may take"
#define TWICE "What two machines doing it at once would do"
#define BACKUP                                                                                                               \
	"do=backup needs=disk>=100,system=linux best=most:disk,is:power=mains wake=5m until=2h next=1m alive=5m longest=6h " \
	"twice=harmful with=/home/my%20files every=1d"
#define PLAIN "do=thumbs needs=nothing best=any wake=no until=never next=30s alive=3m longest=1h twice=harmless"

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	const uint64_t now = (uint64_t)QDateTime::currentMSecsSinceEpoch(), ago = now - 5u * MINUTE, soon = now + 60u * 24u * MINUTE;
	fzn_delegated_view v(node, nullptr);
	auto *table = by_name<QTableWidget>(&v, "Work any of your machines may do");
	QPushButton *const drop = button(&v, "Drop"), *const again = button(&v, "Do it again now"),
	                   *const state = button(&v, "State it"), *const fresh = button(&v, "New work...");

	v.answer_binary(node_binary, nullptr);
	/* NONE, AND NOT READ, told apart. */
	CHECK(v.refresh() && v.rows().isEmpty() && v.status() == "No work is stated yet.", "no work was not said to be none");
	silent = 1;
	CHECK(!v.refresh() && v.status() == "The node did not answer.", "a silent node was not said to be silent");
	silent = 0;

	/* HOW EACH STANDS, in words, by the machines' names; what nobody does first. */
	tasks = {
		{ "waits", PLAIN, FZN_RPC_TASK_WAITING, soon, soon, 0, 1, 0, "", "", 0 },
		{ "open", BACKUP, FZN_RPC_TASK_OPEN, ago, 0, 0xaa, 3, 1, "", "the volume is not mounted", 0xaa },
		{ "asks", BACKUP, FZN_RPC_TASK_CLAIMED, ago, 0, 0xcc, 3, 0, "", "", 0 },
		{ "at-it", BACKUP, FZN_RPC_TASK_WORKING, ago, soon, 0xbb, 3, 1, "", "", 0xaa },
		{ "done", BACKUP, FZN_RPC_TASK_DONE, ago, soon, 0xaa, 3, 0, "", "812 MB copied", 0 },
		{ "wrong", PLAIN, FZN_RPC_TASK_WRONG, ago, 0, 0xaa, 1, 0, "the host that tried it says no host could", "no such volume", 0 },
		{ "late", PLAIN, FZN_RPC_TASK_LATE, ago, 0, 0, 1, 0, "nobody began it in time", "", 0 },
		{ "nobody", BACKUP, FZN_RPC_TASK_OPEN, ago, 0, 0, 0, 0, "no host of the estate may do it", "", 0 },
		{ "failed", PLAIN, FZN_RPC_TASK_OPEN, ago, 0, 0xaa, 1, 1, "every host that may do it has failed", "", 0xaa },
	};
	CHECK(v.refresh() && v.rows().size() == 9, "the work was not listed");
	{
		const QStringList rows = v.rows();
		const auto row = [&rows](const char *name) {
			for (const QString &r : rows)
				if (r.startsWith(QLatin1String(name) + QStringLiteral(": ")))
					return r.mid((int)strlen(name) + 2);
			return QString();
		};

		CHECK(row("waits").startsWith("Waits for its time, "), "work whose time is to come was not said to wait");
		CHECK(row("open").startsWith("To be done since ") && row("open").contains("Machines that may: 3, of which tried: 1.")
		              && row("open").endsWith("Last said by nas: the volume is not mounted"),
		      "work to be done did not say by how many, how many tried, or what the last said");
		CHECK(row("asks") == "To be done by tower, which asks the others first.", "a machine asking the others was not said so");
		CHECK(row("at-it").startsWith("Being done by this device, since "), "who is at it, or since when, was not said");
		CHECK(row("done").startsWith("Done by nas, ") && row("done").endsWith("It said: 812 MB copied"),
		      "who did it, when or what it said was not shown");
		CHECK(row("wrong") == "It can be done nowhere, found nas, and is tried no more. It said: no such volume",
		      "work that can be done nowhere did not say so and why");
		CHECK(row("late") == "Nobody began it in time, so it was not done.", "work begun by nobody was not said so");
		CHECK(row("nobody").startsWith("Nobody can do it: none of your machines may"), "work nobody may do was not said so");
		CHECK(row("failed").startsWith("Nobody can do it: every machine that may has tried"), "work all failed at was not said so");
		CHECK(rows.value(0).startsWith("failed") && rows.value(3).startsWith("wrong") && rows.value(4).startsWith("asks")
		              && table->item(0, 1)->font().bold() && !table->item(4, 1)->font().bold(),
		      "what nobody does was not first, or not marked");
		CHECK(!table->item(8, 2)->text().isEmpty() && table->item(0, 2)->text().isEmpty(), "when next was not shown, or made up");
	}
	/* A REFRESH ASKS THE LIST ALONE with nothing chosen, and one plan with something. */
	{
		const int l = lists, p = plans, s = siblings;

		CHECK(v.refresh() && lists == l + 1 && plans == p && siblings == s, "a refresh asked for more than the list");
		v.select(5);
		CHECK(plans == p + 1 && planned == "at-it" && planned_text.empty(), "the chosen work's plan was not asked for once");
		CHECK(v.refresh() && lists == l + 2 && plans == p + 2, "a refresh asked for more than the list and one plan");
	}
	/* THE STATEMENT IN SENTENCES, each thing it says. */
	{
		const QStringList said = v.statement().mid(2).split("\n- ");

		CHECK(said.value(0) == "What is done is backup, given \"/home/my files\"."
		              && said.value(1) == "A machine that offers it may do it where disk is at least 100, and system is linux."
		              && said.value(2) == "The best is the most disk, then one whose power is mains."
		              && said.value(3) == "A better machine that is off is woken, and waited for 5 min."
		              && said.value(4) == "Not begun within 2 h of its time, it is not done."
		              && said.value(5) == "A machine that does not begin within 1 min is passed by for the next one."
		              && said.value(6).contains("silent for 5 min") && said.value(7).contains("not done within 6 h")
		              && said.value(8).startsWith("Two machines doing it at once would do harm")
		              && said.value(9) == "It is done again and again, a day apart." && said.size() == 10,
		      "the statement was not read back in sentences");
	}
	/* WHO, IN WHICH ORDER: one failed, one off, the one at it, and what the rest lack. */
	{
		const QStringList plan = v.plan().split('\n');

		CHECK(plan.value(0) == "1. nas: had its turn and failed, so it is passed over"
		              && plan.value(1) == "2. tower: as soon as it is on (it is off now)" && plan.value(2) == "3. this device: is doing it now"
		              && plan.value(3) == "Not phone, tv: no program there offers backup." && plan.size() == 4,
		      "the plan did not say who, in which order, who failed and why not the rest");
	}
	shots(&v, "delegated_view_chosen", 640);
	/* WHAT IS CHOSEN STAYS SO as the rows move, and goes with what is dropped elsewhere. */
	{
		tasks.push_back({ "another", PLAIN, FZN_RPC_TASK_DONE, ago, 0, 0xaa, 1, 0, "", "", 0 });
		CHECK(v.refresh() && table->currentRow() == 6 && planned == "at-it" && !v.plan().isEmpty(),
		      "a refresh that moved the rows left another chosen");
		tasks.erase(tasks.begin() + 3);
		CHECK(v.refresh() && v.plan().isEmpty() && table->selectedItems().isEmpty() && !v.again(),
		      "work gone left another chosen in its place");
	}
	/* ON A PHONE one at a time, and Back; on a wide screen beside each other. */
	{
		v.set_narrow(true);
		CHECK(table->isVisibleTo(&v) && table->isColumnHidden(2), "a phone's width did not show the list alone");
		shots(&v, "delegated_view", 640, true);
		v.select(0);
		CHECK(!table->isVisibleTo(&v) && says(&v, "What was stated"), "the chosen work did not take the list's place on a phone");
		shots(&v, "delegated_view_chosen_narrow", 640, true);
		by_name<QPushButton>(&v, "Back from the chosen work to the list")->click();
		CHECK(table->isVisibleTo(&v) && !says(&v, "What was stated"), "Back did not go to the list");
		v.set_narrow(false);
		v.select(0);
		CHECK(table->isVisibleTo(&v) && says(&v, "What was stated"), "a wide screen did not show both");
	}

	/* DROPPED BY PRESSING AGAIN; done again at the first press, but where that stops a
	 * machine at it. */
	const auto row_of = [table](const char *name) {
		for (int r = 0; r < table->rowCount(); r++)
			if (table->item(r, 0)->text() == name)
				return r;
		return -1;
	};
	v.select(row_of("done"));
	again->click();
	CHECK(again_name == "done" && v.status() == "done is to be done again." && v.rows().join('\n').contains("done: To be done since"),
	      "work was not done again");
	again_name.clear();
	v.select(row_of("asks"));
	again->click();
	CHECK(again_name.empty() && v.status().contains("once more to stop it"), "a machine at it was stopped by one press");
	again->click();
	CHECK(again_name == "asks", "the second press did not do it again");
	v.select(row_of("waits"));
	again->click();
	CHECK(v.status().startsWith("waits is not done before its time"), "work that waits for its time was said to be done again now");
	v.select(row_of("done"));
	drop->click();
	CHECK(dropped.empty() && v.status().startsWith("Press Drop again to drop done:"), "Drop acted at the first press");
	drop->click();
	CHECK(dropped == "done" && v.status() == "done is dropped." && row_of("done") < 0 && v.plan().isEmpty(), "work was not dropped");
	v.select(0);
	refused = 1;
	CHECK(!v.drop() && v.status() == "only a device of yours may state work", "a refusal was not said in the node's words");
	refused = 0;

	/* THE FORM: nothing in it, all ten marked, the name first to type in. */
	v.show();
	fresh->click();
	CHECK(state->isVisibleTo(&v) && !table->isVisibleTo(&v), "New work did not open the form");
	{
		static const char *const NEEDED[] = { NAME_FIELD, DOES, NEEDS, BEST, WAKE, UNTIL, NEXT, ALIVE, LONGEST, TWICE };

		for (const char *title : NEEDED)
			CHECK(says(&v, QString::fromLatin1(title) + " (not said yet)"), title);
		for (QRadioButton *b : v.findChildren<QRadioButton *>())
			CHECK(!b->isChecked(), "a way was chosen for the person");
		for (QLineEdit *e : v.findChildren<QLineEdit *>())
			if (!e->inherits("QDateTimeEdit") && !qobject_cast<QAbstractSpinBox *>(e->parentWidget()))
				CHECK(e->text().isEmpty(), "a value was filled in for the person");
		CHECK(v.form_plan().count("\n- ") == 10, "what is still to be said was not listed");
		CHECK(v.focusWidget() && v.focusWidget()->accessibleName() == NAME_FIELD, "the name was not ready to type in");
	}
	shots(&v, "delegated_view_new", 2600);
	/* WHAT THE MACHINES PUBLISH IS OFFERED: operations, facts and the values they have. */
	{
		auto *does = by_name<QComboBox>(&v, DOES), *fact = by_name<QComboBox>(&v, NEEDS ": which fact"),
		     *value = by_name<QComboBox>(&v, NEEDS ": the value");

		CHECK(does->count() == 2 && does->itemText(0) == "backup" && does->itemText(1) == "thumbs" && says(&v, "Offered now: backup, thumbs."),
		      "the operations the machines offer were not offered");
		does->setEditText("polish");
		CHECK(says(&v, "No machine offers polish now"), "an operation nobody offers was not said so");
		does->setEditText("backup");
		CHECK(says(&v, "Offered by nas, this device, tower."), "who offers the operation was not said");
		pick(&v, NEEDS, "Only where all of this is so:");
		CHECK(fact->findText("disk") >= 0 && fact->findText("room") >= 0 && fact->findText("do.backup") < 0,
		      "the facts the machines say were not offered");
		fact->setEditText("disk");
		CHECK(value->findText("900") >= 0 && says(&v, "Now: 900 on nas, 120 on this device, 400 on tower, 40 on phone.")
		              && says(&v, "so count as not having it: 1."),
		      "what the machines say of the fact was not shown");
		fact->setEditText("free");
		CHECK(says(&v, "Now, in GiB, to about an eighth, where that machine's user keeps files: 810 on nas."),
		      "what the space free is counted in was not said");
		fact->setEditText("disk");
	}
	/* STATED TOO EARLY: nothing goes to the node, and the first thing lacking is gone to. */
	{
		stated.clear();
		state->click();
		CHECK(stated.empty() && v.status().startsWith("Not stated:") && v.focusWidget() && v.focusWidget()->accessibleName() == NAME_FIELD,
		      "a statement with things left out was sent, or the first of them not gone to");
	}
	/* EACH THING SAID, and what is half said is not passed over. */
	by_name<QLineEdit>(&v, NAME_FIELD)->setText("nightly");
	term(&v, NEEDS, "disk", "is at least", "lots");
	by_name<QPushButton>(&v, "Add this condition")->click();
	CHECK(says(&v, "compare whole numbers, and lots is none"), "a condition no machine could be judged by was taken");
	by_name<QComboBox>(&v, NEEDS ": the value")->setEditText("100");
	CHECK(!v.check() && says(&v, "Press Add to take this in"), "a condition chosen and not added was left out unsaid");
	by_name<QPushButton>(&v, "Add this condition")->click();
	term(&v, NEEDS, "room", "is", "two words");
	by_name<QPushButton>(&v, "Add this condition")->click();
	CHECK(says(&v, "room is two words"), "a condition added was not shown in words");
	by_name<QPushButton>(&v, "Remove room is two words")->click();
	QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
	CHECK(!says(&v, "room is two words"), "a condition was not taken away");
	pick(&v, BEST, "By these, the first deciding first:");
	term(&v, BEST, "disk", "the most first", "");
	by_name<QPushButton>(&v, "Add this wish")->click();
	pick(&v, WAKE, "Yes, for this long:");
	CHECK(!v.check() && says(&v, "Say how long."), "a wait of no length was passed over");
	length(&v, WAKE, "5", "minutes");
	pick(&v, UNTIL, "Never too late");
	by_name<QLineEdit>(&v, NEXT ": how many")->setText("1");
	CHECK(!v.check() && says(&v, "Say whether that is seconds, minutes, hours or days."), "a number of nothing was given a unit");
	length(&v, NEXT, "1", "minutes");
	length(&v, ALIVE, "2", "minutes");
	length(&v, LONGEST, "6", "hours");
	CHECK(!v.check() && v.form_plan().endsWith("- " TWICE) && says(&v, TWICE " (not said yet)") && !says(&v, ALIVE " (not said yet)"),
	      "the one thing left was not said to be it");
	pick(&v, TWICE, "Harm: it must never happen");
	/* WHAT THE NODE FINDS WRONG, in its words, at the field it is about. */
	CHECK(!v.check() && v.form_plan().startsWith("alive is 3m at least"), "what the node finds wrong was not shown");
	{
		QLabel *wrong = nullptr;
		const auto at = [&v](QWidget *w) { return w->mapTo(&v, QPoint(0, 0)).y(); };

		for (QLabel *l : by_name<QScrollArea>(&v, "What the work needs said")->findChildren<QLabel *>())
			if (l->isVisibleTo(&v) && l->text().startsWith("alive is 3m at least"))
				wrong = l;
		QCoreApplication::processEvents();
		CHECK(wrong && at(wrong) > at(by_name<QLineEdit>(&v, ALIVE ": how many"))
		              && at(wrong) < at(by_name<QLineEdit>(&v, LONGEST ": how many")),
		      "what is wrong did not stand at its field");
		stated.clear();
		state->click();
		CHECK(stated.empty() && v.focusWidget() && v.focusWidget()->accessibleName() == ALIVE ": how many",
		      "words the node refuses were sent, or their field not gone to");
	}
	/* AND WHO WOULD DO IT, before anything is stated. */
	length(&v, ALIVE, "5", "minutes");
	CHECK(v.form_plan() == "Being asked...", "the plan of words since changed stood");
	CHECK(v.check() && v.form_plan().split('\n').value(0) == "1. nas: at once"
	              && v.form_plan().contains("2. tower: after 1 min, if none before it has begun (it is off now)")
	              && v.form_plan().contains("3. this device: after 6 min, if none before it has begun") && stated.empty(),
	      "who would do it was not shown before it was stated");
	/* AN ARGUMENT whole, and one typed and not added not lost. */
	by_name<QLineEdit>(&v, "What the operation is given")->setText("/home/my files");
	CHECK(!v.check(), "an argument typed and not added was left out unsaid");
	by_name<QPushButton>(&v, "Add this argument")->click();
	length(&v, "Done again each", "1", "days");
	/* TAKEN BACK, what may be left out: a chooser that cannot be emptied kept the form from
	 * being stated. */
	length(&v, "Done again each", "", "not again");
	CHECK(v.check() && !says(&v, "again and again"), "a time chosen could not be taken back");
	term(&v, BEST, "", "the least first", "");
	CHECK(v.check(), "a chooser touched and no fact chosen kept the work from being stated");
	length(&v, "Done again each", "1", "days");
	/* WHAT IS TYPED STAYS, over a refresh and over a look at the list. */
	{
		const int l = lists, p = plans;

		CHECK(v.refresh() && lists == l + 1 && plans == p + 1 && planned == "nightly"
		              && by_name<QLineEdit>(&v, NAME_FIELD)->text() == "nightly" && says(&v, "disk is at least 100"),
		      "a refresh took away what was typed, or asked for more than it shows");
		v.close_form();
		CHECK(table->isVisibleTo(&v) && v.status().contains("What you typed is kept"), "Back did not say what became of what was typed");
		fresh->click();
		CHECK(by_name<QLineEdit>(&v, NAME_FIELD)->text() == "nightly" && v.check(), "what was typed was gone at the next opening");
	}
	shots(&v, "delegated_view_form", 2600);
	/* STATED, in a task's words. */
	stated.clear();
	silent = 1;
	state->click();
	CHECK(stated.empty() && v.status() == "Not stated: The node did not answer." && says(&v, "disk is at least 100"),
	      "a node that did not answer was not said, or what is typed went");
	silent = 0;
	state->click();
	CHECK(stated == "nightly"
	              && stated_text
	                         == "do=backup needs=disk>=100 best=most:disk wake=5m until=never next=1m alive=5m longest=6h twice=harmful "
	                            "with=/home/my%20files every=1d",
	      "the words stated were not those said");
	CHECK(table->isVisibleTo(&v) && v.status() == "nightly is stated." && !v.statement().isEmpty() && table->currentRow() == row_of("nightly"),
	      "stated, it was not shown and chosen");
	/* CHANGED: its words in the form, all of them, and sent the same where nothing is. */
	button(&v, "Change...")->click();
	CHECK(v.check(), "work to change did not fill the form");
	stated_text.clear();
	state->click();
	CHECK(stated_text
	              == "do=backup needs=disk>=100 best=most:disk wake=5m until=never next=1m alive=5m longest=6h twice=harmful "
	                 "with=/home/my%20files every=1d",
	      "work opened to change and not changed was stated in other words");
	/* STATED ANEW ELSEWHERE, sec 2420: the form, opened and left, says what the work says now;
	 * and where it was typed in, what it would undo is said first. */
	{
		const std::string was = tasks.back().text;
		const auto moved = [&was](const char *longest) {
			std::string now = was;
			const size_t at = now.find("longest=6h");

			if (at != std::string::npos)
				now.replace(at, 10, longest);
			return now;
		};

		button(&v, "Change...")->click();
		v.close_form();
		tasks.back().text = moved("longest=7h");
		CHECK(tasks.back().text != was && v.refresh(), "fixture: stated anew elsewhere");
		v.select(row_of("nightly"));
		button(&v, "Change...")->click();
		stated_text.clear();
		state->click();
		CHECK(stated_text.find("longest=7h") != std::string::npos, "a form opened before stated what the work said then");
		v.select(row_of("nightly"));
		button(&v, "Change...")->click();
		length(&v, ALIVE, "9", "minutes");
		tasks.back().text = moved("longest=8h");
		stated_text.clear();
		state->click();
		CHECK(stated_text.empty() && v.status().startsWith("nightly was changed elsewhere since you began."),
		      qPrintable("work changed meanwhile was written over unsaid: " + v.status()));
		state->click();
		CHECK(stated_text.find("alive=9m") != std::string::npos && stated_text.find("longest=7h") != std::string::npos,
		      "said twice, it was not stated");
		tasks.back().text = was;
		(void)v.refresh();
	}
	/* A TIME TO THE MILLISECOND, as a program states it, is not rounded by being looked at. */
	tasks.push_back({ "timed", PLAIN " from=1900000012345", FZN_RPC_TASK_WAITING, 1900000012345u, 1900000012345u, 0, 1, 0, "", "", 0 });
	(void)v.refresh();
	v.select(row_of("timed"));
	button(&v, "Change...")->click();
	stated_text.clear();
	state->click();
	CHECK(stated_text == PLAIN " from=1900000012345", "the time of work opened to change was rounded");
	/* A TIME OF THE CLOCK, as a person states it, is a day in words, and stays what they said. */
	tasks.push_back({ "night", PLAIN " from=02:00 every=1d phase=1900000040000", FZN_RPC_TASK_WAITING, 1900000040000u, 1900000040000u, 0, 1, 0, "", "", 0 });
	(void)v.refresh();
	begins = 1900000040000u;
	v.select(row_of("night"));
	CHECK(v.statement().contains("not begun before " + QLocale().toString(QDateTime::fromMSecsSinceEpoch(1900000040000), QLocale::ShortFormat)),
	      "from=02:00 is not told as the day it is");
	CHECK(v.plan().contains("That is from " + QLocale().toString(QDateTime::fromMSecsSinceEpoch(1900000040000), QLocale::ShortFormat)),
	      "the plan does not say from when");
	begins = 0;
	button(&v, "Change...")->click();
	stated_text.clear();
	state->click();
	CHECK(stated_text == PLAIN " every=1d from=02:00", "a time of the clock, opened to change, was stated as another");
	/* AFTER OTHER WORK, sec 2226: chosen of what there is, told in words, and stated so. */
	tasks.push_back({ "verify", PLAIN " after=nightly", FZN_RPC_TASK_WAITING, 0, 0, 0, 1, 0, "", "", 0 });
	(void)v.refresh();
	v.select(row_of("verify"));
	CHECK(v.statement().contains("once each time nightly has been done") && says(&v, "Waits until nightly has been done."),
	      "work that comes after other work is not told so");
	button(&v, "Change...")->click();
	{
		QComboBox *const after = by_name<QComboBox>(&v, "After which other work");

		CHECK(after && after->currentText() == "nightly" && after->findText("timed") >= 0 && after->findText("verify") < 0,
		      "the work it may come after is not offered, or it is itself");
		stated_text.clear();
		state->click();
		CHECK(stated_text == PLAIN " after=nightly", "work after other work, opened to change, was stated as another");
	}
	/* A NAME THERE IS ALREADY takes that work's place, which is asked first. */
	fresh->click();
	CHECK(by_name<QLineEdit>(&v, NAME_FIELD)->text().isEmpty(), "new work began with the words of the last");
	by_name<QLineEdit>(&v, NAME_FIELD)->setText("nightly");
	by_name<QComboBox>(&v, DOES)->setEditText("thumbs");
	pick(&v, NEEDS, "Any that offers it");
	pick(&v, BEST, "None is better than another");
	pick(&v, WAKE, "No, not waited for");
	pick(&v, UNTIL, "Never too late");
	length(&v, NEXT, "30", "seconds");
	length(&v, ALIVE, "3", "minutes");
	length(&v, LONGEST, "1", "hours");
	pick(&v, TWICE, "No harm: it is done twice");
	stated.clear();
	state->click();
	CHECK(stated.empty() && v.status().startsWith("There is work called nightly already."), "work there is was replaced unasked");
	state->click();
	CHECK(stated == "nightly" && stated_text == PLAIN, "the second press did not state it");
	/* A SILENT NODE keeps the rows there were, and is said. */
	silent = 1;
	CHECK(!v.refresh() && v.status() == "The node did not answer." && !v.rows().isEmpty(), "a silent node took the rows away");
	silent = 0;
	/* AS WIDE AS A COVER SCREEN, also with a finger's sizes: nothing of the form is cut off. */
	{
		const fzn_test_touch touch;
		fzn_delegated_view w(node, nullptr);

		w.answer_binary(node_binary, nullptr);
		w.set_narrow(true);
		w.resize(320, 640);
		w.show();
		(void)w.refresh();
		w.open_new();
		pick(&w, NEEDS, "Only where all of this is so:");
		pick(&w, BEST, "By these, the first deciding first:");
		pick(&w, WAKE, "Yes, for this long:");
		QCoreApplication::processEvents();
		QScrollArea *const fields = by_name<QScrollArea>(&w, "What the work needs said");
		const bool fits = w.width() == 320 && fields->widget()->width() <= fields->viewport()->width();
		CHECK(fits, "the form is cut off at 320 px");
		/* AND BY WHAT, as fonts differ from machine to machine. */
		if (!fits)
			for (const QWidget *part : fields->widget()->findChildren<QWidget *>())
				if (!part->isHidden() && part->minimumSizeHint().width() > fields->viewport()->width() / 3)
					fprintf(stderr, "    %d of %d px: %s '%s' in %s\n", part->minimumSizeHint().width(), fields->viewport()->width(),
					        part->metaObject()->className(), qPrintable(part->accessibleName()),
					        part->parentWidget()->metaObject()->className());
		if (getenv("FZN_SHOT_DIR"))
			(void)w.grab().save(QString::fromUtf8(getenv("FZN_SHOT_DIR")) + "/touch.png");
	}
	/* EVERY FIELD NAMED, for a screen reader. */
	for (QWidget *w : v.findChildren<QWidget *>())
		if ((qobject_cast<QLineEdit *>(w) && !qobject_cast<QAbstractSpinBox *>(w->parentWidget())) || qobject_cast<QComboBox *>(w))
			CHECK(!w->accessibleName().isEmpty(), "a field had no name for a screen reader");

	if (failures) {
		fprintf(stderr, "gui delegated_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui delegated_view_test: all %d checks passed\n", checks);
	return 0;
}
