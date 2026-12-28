/*
 * retention_view_test -- the retention rules on a widget, against a node of
 * the test's own: this node's rules kept by `log/rules` and parsed by
 * `log/retain`, the real modules, and the estate's held as their canonical
 * texts. sec 485.
 */

extern "C" {
#include "../../log/rules.h"
}

#include "../retention_view.h"
#include "shot.h"

#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QLineEdit>
#include <QSpinBox>
#include <QThread>

#include <stdio.h>
#include <string.h>
#include <QAbstractItemView>
#include <functional>

/* A ROW CHOSEN STAYS CHOSEN ACROSS A REFRESH (sec 1488): the list named
 * `name`, its row `row` chosen, `again` run as a host's poll would, and
 * the same row's text still the one chosen. */
static bool kept_row(QWidget *v, const QString &name, int row, const std::function<bool()> &again)
{
	for (QAbstractItemView *w : v->findChildren<QAbstractItemView *>())
		if (w->accessibleName() == name) {
			const QModelIndex at = w->model()->index(row, 0);
			const QString was = at.data().toString();
			w->setCurrentIndex(at);
			if (was.isEmpty() || !again())
				return false;
			return w->currentIndex().isValid() && w->currentIndex().data().toString() == was;
		}
	return false;
}

static int checks, failures;

#define CHECK(cond, what)                                                                      \
	do {                                                                                   \
		checks++;                                                                      \
		if (!(cond)) {                                                                 \
			failures++;                                                            \
			fprintf(stderr, "  FAIL retention_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                              \
	} while (0)


#define MEM_ROWS 80u

struct row {
	int used;
	fzn_persist_slot_t slot;
	uint8_t subject[FZN_PUBKEY_LEN];
	uint8_t bytes[512];
	size_t len;
};

static struct row rows[MEM_ROWS];
static int no_list;

static struct row *find(fzn_persist_slot_t slot, const uint8_t *subject)
{
	size_t i;

	for (i = 0; i < MEM_ROWS; i++)
		if (rows[i].used && rows[i].slot == slot && subject
		    && memcmp(rows[i].subject, subject, FZN_PUBKEY_LEN) == 0)
			return &rows[i];
	return NULL;
}

static int mem_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                    size_t cap, size_t *len)
{
	struct row *r = find(slot, subject);

	(void)ctx;
	if (!r || r->len > cap)
		return 0;
	memcpy(out, r->bytes, r->len);
	*len = r->len;
	return 1;
}

static int mem_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                    const uint8_t *bytes, size_t len)
{
	struct row *r = find(slot, subject);
	size_t i;

	(void)ctx;
	for (i = 0; !r && i < MEM_ROWS; i++)
		if (!rows[i].used)
			r = &rows[i];
	if (!r || !subject || len > sizeof(r->bytes))
		return 0;
	r->used = 1;
	r->slot = slot;
	memcpy(r->subject, subject, FZN_PUBKEY_LEN);
	memcpy(r->bytes, bytes, len);
	r->len = len;
	return 1;
}

static int mem_list(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max, size_t *count)
{
	size_t i, n = 0;

	(void)ctx;
	if (no_list)
		return 0;
	for (i = 0; i < MEM_ROWS; i++)
		if (rows[i].used && rows[i].slot == slot) {
			if (n == max)
				return 0;
			memcpy(out + (n * FZN_PUBKEY_LEN), rows[i].subject, FZN_PUBKEY_LEN);
			n++;
		}
	*count = n;
	return 1;
}

static int mem_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	struct row *r = find(slot, subject);

	(void)ctx;
	if (r)
		r->used = 0;
	return 1;
}

static const fzn_persist_ops_t OPS = { mem_load, mem_save, mem_list, mem_remove, NULL, NULL, NULL };

static int toy_hash(void *ctx, uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len)
{
	size_t i;

	(void)ctx;
	memset(out, 0x5c, out_len);
	for (i = 0; i < in_len; i++)
		out[i % out_len] = (uint8_t)((out[i % out_len] * 31u) ^ in[i]);
	return 1;
}

static const fzn_hash_ops_t HASH = { toy_hash, NULL };

/* THE NODE: `silent` answers nothing, `not_root` refuses the estate's
 * writes as a node that stands as neither. */
static int silent, not_root;
static QStringList estate;

/* `ok COUNT RULE ...`, each rule escaped into one word as `node/admin.c`
 * does. */
static size_t listing(const QStringList &rules, char *reply, size_t cap)
{
	QByteArray out = QByteArray("ok ") + QByteArray::number(rules.size());
	int i, j;

	for (i = 0; i < rules.size(); i++) {
		QByteArray r = rules[i].toUtf8();

		out.append(' ');
		for (j = 0; j < r.size(); j++) {
			unsigned char c = (unsigned char)r[j];

			if (c < 0x21u || c == '%' || c == ',' || c == 0x7fu)
				out.append(QByteArray("%") + QByteArray::number(c, 16).toUpper().rightJustified(2, '0'));
			else
				out.append((char)c);
		}
	}
	out.append('\n');
	return (size_t)snprintf(reply, cap, "%s", out.constData());
}

static QString canonical(const char *text, bool *ok)
{
	fzn_retain_rule_t r;
	char t[FZN_RETAIN_TEXT_MAX];
	size_t len = 0;

	*ok = fzn_retain_parse(text, strlen(text), &r) == FZN_RETAIN_OK
	      && fzn_retain_text(&r, t, sizeof(t), &len) == FZN_RETAIN_OK;
	return *ok ? QString::fromUtf8(t) : QString();
}

/* WHAT THE NODE WAS ASKED, sec 2069: every add of the estate's, as sent. */
static QStringList estate_adds;

/* `get weigh SCOPE RULE`, sec 2069: a rule naming 3650d or 3000d weighs
 * past the estate's bounds, on 2 of 3 hosts; any other a little. */
static size_t weigh_answer(const char *line, char *reply, size_t cap)
{
	const bool estate = !strncmp(line, "get weigh estate-retention ", 27u);
	const bool heavy = estate && (strstr(line, " 3650d") || strstr(line, " 3000d"));

	return (size_t)snprintf(reply, cap, "ok 0 1 0 %d %d %d %d %d 1048576 %s 3145728 %s 0 0 0 0 0 10737418240 1073741824\n",
	                        heavy ? 1 : 0, estate ? 3 : 1, estate ? 3 : 1, estate ? 2 : 1, estate ? 2 : 1,
	                        heavy ? "8589934592" : "524288", heavy ? "20000000000" : "2097152");
}

/* WHAT EACH RULE COSTS, sec 2081: a keep heavy past a byte's budget, or
 * suspended, and a prune that lets go and refuses suspension. */
#define KEEP_ID "0123456789abcdef"
#define PRUNE_ID "fedcba9876543210"
static int keep_suspended, keep_kept;
static QStringList holds;

static size_t load_answer(const char *line, char *reply, size_t cap)
{
	const char *state = keep_suspended ? "suspended" : "heavy";

	if (!strcmp(line, "list rule-evaluate 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 2 0 " KEEP_ID ",host,0,1,%s,0,2048,0,1000,0,0,keep%%20*%%20copy%%20count%%2040 " PRUNE_ID
		                        ",estate,0,1,ok,0,0,0,0,0,0,prune%%20*%%20copy%%20count%%2060\n",
		                        state);
	if (!strcmp(line, "list rule-budget 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 " KEEP_ID ",retain,%s,%d,moved,1000,0,0,1,0,900000000,keep%%20*%%20copy%%20count%%2040\n",
		                        state, keep_kept);
	holds << QString::fromUtf8(line);
	if (!strcmp(line, "add rule-suspend " PRUNE_ID))
		return (size_t)snprintf(reply, cap, "error that rule lets go: suspending it would make the load grow; remove it instead\n");
	if (!strcmp(line, "add rule-suspend " KEEP_ID) || !strcmp(line, "remove rule-suspend " KEEP_ID)) {
		keep_suspended = line[0] == 'a';
		return (size_t)snprintf(reply, cap, "ok " KEEP_ID "\n");
	}
	if (!strcmp(line, "add rule-keep " KEEP_ID) || !strcmp(line, "remove rule-keep " KEEP_ID)) {
		keep_kept = line[0] == 'a';
		return (size_t)snprintf(reply, cap, "ok " KEEP_ID "\n");
	}
	return 0;
}

static size_t node_ask(void *ctx, const char *line, char *reply, size_t cap)
{
	fzn_retain_rule_t rules[FZN_LOG_RULES_MAX], r;
	size_t n = 0, i;
	bool ok = false;

	(void)ctx;
	if (silent)
		return 0;
	if (!strcmp(line, "list retention")) {
		QStringList all;
		char t[FZN_RETAIN_TEXT_MAX];
		size_t len = 0;

		if (fzn_log_rules_list(&OPS, rules, FZN_LOG_RULES_MAX, &n) != FZN_LOG_RULES_OK)
			return (size_t)snprintf(reply, cap, "error the rules did not read\n");
		for (i = 0; i < n; i++)
			if (fzn_retain_text(&rules[i], t, sizeof(t), &len) == FZN_RETAIN_OK)
				all << QString::fromUtf8(t);
		return listing(all, reply, cap);
	}
	if (!strcmp(line, "list estate-retention"))
		return listing(estate, reply, cap);
	if (!strncmp(line, "get weigh retention ", 20u) || !strncmp(line, "get weigh estate-retention ", 27u))
		return weigh_answer(line, reply, cap);
	if (!strncmp(line, "list rule-", 10u) || strstr(line, " rule-suspend ") || strstr(line, " rule-keep "))
		return load_answer(line, reply, cap);
	if (!strncmp(line, "add retention ", 14u) || !strncmp(line, "remove retention ", 17u)) {
		int add = line[0] == 'a';
		const char *text = line + (add ? 14 : 17);
		fzn_log_rules_err_t err;

		if (fzn_retain_parse(text, strlen(text), &r) != FZN_RETAIN_OK)
			return (size_t)snprintf(reply, cap, "malformed not a rule\n");
		err = add ? fzn_log_rules_add(&OPS, &HASH, &r, 1u) : fzn_log_rules_remove(&OPS, &HASH, &r);
		return (size_t)snprintf(reply, cap, err == FZN_LOG_RULES_OK ? "ok\n" : "error %s\n",
		                        fzn_log_rules_err_str(err));
	}
	if (!strncmp(line, "add estate-retention ", 21u)
	    || !strncmp(line, "remove estate-retention ", 24u)) {
		int add = line[0] == 'a';
		const char *text = line + (add ? 21 : 24);
		const bool force = add && !strncmp(text, "force ", 6u);

		if (add)
			estate_adds << QString::fromUtf8(line);
		if (force)
			text += 6;
		QString c = canonical(text, &ok);
		/* TOO HEAVY unless forced, as node/admin.c's weigh hook refuses. */
		if (ok && add && !force && (strstr(text, " 3650d") || strstr(text, " 3000d")))
			return (size_t)snprintf(reply, cap, "error too heavy: on 2 of 3 hosts, the estate would hold 19 GB "
			                                    "where it holds 3.0 MB. Add it with force to apply it anyway.\n");

		if (!ok)
			return (size_t)snprintf(reply, cap, "malformed not a rule\n");
		if (not_root)
			return (size_t)snprintf(reply, cap,
			                        "error this node stands as neither a root nor an admin\n");
		if (add && estate.contains(c))
			return (size_t)snprintf(reply, cap, "error the rule is the estate's already\n");
		if (!add && !estate.contains(c))
			return (size_t)snprintf(reply, cap, "error no such estate rule\n");
		if (add)
			estate << c;
		else
			estate.removeAll(c);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	return (size_t)snprintf(reply, cap, "unsupported\n");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");

	QApplication app(argc, argv);

	{
		fzn_retention_view w(node_ask, nullptr);
		/* NO WIDER THAN A 320 px SCREEN, sec 1503: a phone's cover screen. */
		CHECK(w.minimumSizeHint().width() <= 320, "the view is wider than a 320 px cover screen");
		/* AND WITH THE CHOICES OPEN at a finger's size, as a phone has them: the
		 * number's minus and plus are 48 px each (sec 2187). */
		{
			const fzn_test_touch touch;
			fzn_retention_view finger(node_ask, nullptr);
			for (QCheckBox *b : finger.findChildren<QCheckBox *>())
				if (b->text() == QLatin1String("From choices"))
					b->setChecked(true);
			finger.show();
			finger.resize(320, 700);
			QCoreApplication::processEvents();
			CHECK(finger.minimumSizeHint().width() <= 320 && finger.width() == 320,
			      "at a finger's size the choices are wider than a 320 px screen");
		}
		/* A RULE MADE FROM CHOICES, sec 1804: prune fuzznetd's debug and
		 * trace in `notes`, holding "link up", past the newest gigabyte. */
		{
			auto named = [&w](const char *name) -> QWidget * {
				for (QWidget *c : w.findChildren<QWidget *>())
					if (c->accessibleName() == QLatin1String(name))
						return c;
				return nullptr;
			};
			auto *action = qobject_cast<QComboBox *>(named("Keep or prune"));
			auto *program = qobject_cast<QLineEdit *>(named("Whose logs, a program's name"));
			auto *subsystem = qobject_cast<QLineEdit *>(named("Only this subsystem and those below it"));
			auto *match = qobject_cast<QLineEdit *>(named("Only entries holding this text"));
			auto *limit = qobject_cast<QComboBox *>(named("By age, by size or by count"));
			auto *amount = qobject_cast<QSpinBox *>(named("How much"));
			auto *unit = qobject_cast<QComboBox *>(named("In what unit"));
			QCheckBox *debug = nullptr, *trace = nullptr;

			for (QCheckBox *b : w.findChildren<QCheckBox *>()) {
				debug = b->text() == QLatin1String("debug") ? b : debug;
				trace = b->text() == QLatin1String("trace") ? b : trace;
			}
			CHECK(action && program && subsystem && match && limit && amount && unit && debug && trace,
			      "the rule's form was not there to fill");
			QCheckBox *make = nullptr;
			for (QCheckBox *b : w.findChildren<QCheckBox *>())
				make = b->accessibleName() == QLatin1String("Make a rule from choices") ? b : make;
			CHECK(make && action && !action->isVisibleTo(&w),
			      "the form was open before it was asked for, or nothing asks for it");
			if (make)
				make->setChecked(true);
			CHECK(action && action->isVisibleTo(&w), "asking for the form did not open it");
			if (action && program && subsystem && match && limit && amount && unit && debug && trace) {
				action->setCurrentIndex(1);
				program->setText(QStringLiteral("fuzznetd"));
				debug->setChecked(true);
				trace->setChecked(true);
				subsystem->setText(QStringLiteral("notes"));
				match->setText(QStringLiteral("link up"));
				limit->setCurrentIndex(1);
				amount->setValue(1);
				unit->clear();
				unit->addItems({ QStringLiteral("MB"), QStringLiteral("GB") });
				unit->setCurrentIndex(1);
				CHECK(w.compose() == QStringLiteral("prune fuzznetd level=DT subsystem=notes text=link%20up size 1G"),
				      "the form's choices did not make the rule, its text escaped");
				limit->setCurrentIndex(2);
				amount->setValue(500);
				CHECK(w.compose() == QStringLiteral("prune fuzznetd level=DT subsystem=notes text=link%20up count 500"),
				      "a count was written with a unit");
			}
			w.set_rule(QString());
		}

		CHECK(w.node_rules().isEmpty() && w.status() == QStringLiteral("No rules.")
		              && w.estate_status() == QStringLiteral("No rules."),
		      "an empty node shows no rules on either side, and says so");

		w.set_rule(QStringLiteral("prune fuzznetd level=TD text=link%20up age 48h"));
		CHECK(w.add(false)
		              && w.node_rules()
		                         == QStringList{ QStringLiteral(
		                                 "prune fuzznetd level=DT text=link%20up age 2d") }
		              && w.status() == QStringLiteral("1 rule."),
		      "a rule added here is listed once, in the node's canonical spelling");
		w.set_rule(QStringLiteral("prune fuzznetd level=DT text=link%20up age 2d"));
		CHECK(!w.add(false) && w.status() == QStringLiteral("the rule is held already"),
		      "the same rule again is refused in the node's words");
		/* WHAT A RULE WEIGHS, sec 2069: under the line a moment after it is
		 * typed, asked off the window's thread; a heavy one asked again
		 * before it is sent, and sent with force at the second press. */
		{
			auto settle = [&w]() {
				for (int i = 0; i < 500 && w.busy(); i++) {
					QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
					QThread::msleep(5);
				}
				return !w.busy();
			};
			w.set_rule(QStringLiteral("keep * age 3650d"));
			for (int i = 0; i < 300 && w.weighed().isEmpty(); i++) {
				QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
				QThread::msleep(5);
			}
			CHECK(settle() && w.weighed().contains(QStringLiteral("For the estate: on 2 of 3 hosts, it would hold 18.6 GB, where it holds 3.0 MB"))
			              && w.weighed().contains(QStringLiteral("For this host: it would hold"))
			              && w.weighed().contains(QStringLiteral("Too heavy")),
			      "a rule typed was not weighed by itself a moment later, here and for the estate");
			const int asked = estate_adds.size();
			CHECK(!w.add(true) && estate_adds.size() == asked
			              && w.estate_status().contains(QStringLiteral("Press Add again to add it anyway"))
			              && w.estate_status().contains(QStringLiteral("Too heavy")),
			      "a rule weighed too heavy was sent at the first press, or the press did not say why not");
			CHECK(w.add(true) && estate_adds.size() == asked + 1
			              && estate_adds.last() == QStringLiteral("add estate-retention force keep * age 3650d")
			              && w.estate_rules().contains(QStringLiteral("keep * age 3650d")),
			      "the second press did not add the heavy rule by force");
			/* REFUSED BY THE NODE before any weighing came back. */
			w.set_rule(QStringLiteral("keep * age 3000d"));
			CHECK(!w.add(true) && w.estate_status().startsWith(QStringLiteral("too heavy: on 2 of 3 hosts"))
			              && w.estate_status().endsWith(QStringLiteral("Press Add again to add it anyway.")),
			      "the node's refusal for weight was not said with the second press");
			CHECK(w.add(true) && estate_adds.last() == QStringLiteral("add estate-retention force keep * age 3000d"),
			      "the second press after the node's refusal did not force it");
			/* A LIGHT ONE goes at the first press. */
			w.set_rule(QStringLiteral("prune * age 30d"));
			CHECK(w.weigh_now() && settle() && !w.weighed().contains(QStringLiteral("Too heavy"))
			              && w.add(true) && estate_adds.last() == QStringLiteral("add estate-retention prune * age 30d"),
			      "a light rule was held back");
			w.set_rule(QString());
			CHECK(!w.weigh_now() && w.weighed().isEmpty(), "an empty line kept an old estimate");
			for (const QString &r : { QStringLiteral("keep * age 3650d"), QStringLiteral("keep * age 3000d"),
			                          QStringLiteral("prune * age 30d") }) {
				w.set_rule(r);
				w.remove(true);
			}
			w.set_rule(QString());
		}

		/* WHAT EACH RULE COSTS, sec 2081: evaluated as the view opens, off
		 * the window's thread; the heavy keep first, its load beside its
		 * budget and its weight; suspended and resumed by the buttons'
		 * calls; the prune refused in the node's words. */
		{
			auto settled = [&w]() {
				for (int i = 0; i < 500 && w.evaluating(); i++) {
					QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
					QThread::msleep(5);
				}
				return !w.evaluating();
			};
			CHECK(settled() && w.load_rules().size() == 2
			              && w.load_rules()[0].startsWith(QStringLiteral("Heavy: keep * copy count 40\nHere in the last day: moved "))
			              && w.load_rules()[0].contains(QStringLiteral("one rule may move "))
			              && w.load_rules()[0].contains(QStringLiteral("Weighed for the estate: it holds "))
			              && w.load_rules()[1].startsWith(QStringLiteral("prune * copy count 60 (the estate's)"))
			              && w.load_status().contains(QStringLiteral("1 heavy, 0 suspended")),
			      "the rules in force were not evaluated as the view opened, the heavy one said so");
			CHECK(w.suspend(0) && holds.last() == QStringLiteral("add rule-suspend " KEEP_ID) && settled()
			              && w.load_rules()[0].startsWith(QStringLiteral("Suspended: keep * copy count 40")),
			      "Suspend did not suspend the rule chosen, or the list did not say so");
			CHECK(w.resume(0) && holds.last() == QStringLiteral("remove rule-suspend " KEEP_ID) && settled()
			              && w.load_rules()[0].startsWith(QStringLiteral("Heavy: keep")),
			      "Resume did not let the rule run again");
			CHECK(w.keep_running(0, true) && holds.last() == QStringLiteral("add rule-keep " KEEP_ID) && settled(),
			      "Keep running was not asked of the node");
			CHECK(!w.suspend(1) && w.load_status().startsWith(QStringLiteral("that rule lets go")),
			      "a prune was not refused suspension in the node's words");
			CHECK(!w.suspend(-1) && w.load_status() == QStringLiteral("Choose a rule first."),
			      "Suspend with no rule chosen did not ask for one");
		}

		w.set_rule(QStringLiteral("prune * ages 1d"));
		CHECK(!w.add(false) && w.status() == QStringLiteral("not a rule"),
		      "a line that is no rule is refused");
		CHECK(w.refresh() && w.refresh() && w.status() == QStringLiteral("not a rule"),
		      "a host's poll wrote over the answer to Add");

		w.set_rule(QStringLiteral("keep * level=CEW age 90d"));
		CHECK(w.add(true) && w.estate_rules() == QStringList{ QStringLiteral("keep * level=CEW age 90d") }
		              && w.node_rules().size() == 1,
		      "an estate rule is listed on the estate's side, and only there");

		/* A RULE HALF TYPED AND THEN A ROW CHOSEN, sec 2199: the row is meant. */
		w.set_rule(QStringLiteral("keep * age 1d"));
		w.select(false, 0);
		CHECK(w.remove(false) && w.node_rules().isEmpty(),
		      "the row selected is removed by the spelling it was listed in");

		not_root = 1;
		w.set_rule(QStringLiteral("prune * age 1d"));
		CHECK(!w.add(true)
		              && w.estate_status()
		                         == QStringLiteral("this node stands as neither a root nor an admin"),
		      "a node that is neither root nor admin is told so, in its words");
		not_root = 0;
		CHECK(w.refresh()
		              && w.estate_status()
		                         == QStringLiteral("this node stands as neither a root nor an admin"),
		      "a host's poll wrote over the estate's refusal");

		silent = 1;
		CHECK(!w.refresh() && w.status() == QStringLiteral("The node did not answer.")
		              && w.node_rules().isEmpty(),
		      "a node that does not answer says so, rather than showing no rules");
		silent = 0;
		CHECK(w.refresh() && w.estate_rules().size() == 1, "and answering again, shows them");
		CHECK(kept_row(&w, "The estate's rules", 0, [&]() { return w.refresh(); }),
		      "a chosen rule was dropped by a refresh");
		w.set_rule(QString());
		CHECK(!w.remove(false) && w.status() == QStringLiteral("Type or select a rule first."),
		      "removing with nothing typed or selected asks for a rule");
		fzn_test_shot(&w, "retention_view");
	}
	/* MADE BEFORE ITS NODE ANSWERS, sec 2202, as a phone's window is: evaluated
	 * by the first look that finds it there, and by no look after. */
	{
		silent = 1;
		fzn_retention_view w(node_ask, nullptr);
		const auto settled = [&w]() {
			for (int i = 0; i < 1000 && w.evaluating(); i++) {
				QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
				QThread::msleep(5);
			}
			return !w.evaluating();
		};
		CHECK(settled() && w.load_status().contains(QStringLiteral("did not answer")) && !w.refresh() && !w.evaluating(),
		      "a silent node was not said so, or was asked again while silent");
		silent = 0;
		CHECK(w.refresh() && w.evaluating() && settled() && w.load_rules().size() == 2
		              && !w.load_status().contains(QStringLiteral("did not answer")),
		      "the rules were not evaluated once the node answered");
		CHECK(w.refresh() && !w.evaluating(), "every look evaluated the rules again");
	}
	if (failures) {
		fprintf(stderr, "retention_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("retention_view_test: all %d checks passed\n", checks);
	return 0;
}
