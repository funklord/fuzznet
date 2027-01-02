/* See retention_view.h. */

#include "retention_view.h"
#include "compact.h"
#include "count_words.h"
#include "plain_label.h"
#include "keep_place.h"
#include "rpc_ask.h"
#include "combo.h"
#include "size_words.h"
#include "tab_as_read.h"
#include <qtkit/qtkit_announce.h>
#include <qtkit/qtkit_flow_layout.h>
#include <qtkit/qtkit_list.h>

#include <QCheckBox>
#include <QFormLayout>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QSpinBox>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

/* ONE ASKING OFF THE WINDOW'S THREAD (sec 2069, the shape of secs 2030 and
 * 2042): whether the view stopped waiting for it -- then nothing it found
 * is shown. */
struct fzn_retention_view::job {
	std::atomic<bool> stop{ false };
};

/* THE VIEW, AS A THREAD SEES IT: set to nothing under the lock as it goes. */
struct fzn_retention_view::life {
	std::mutex lock;
	fzn_retention_view *view = nullptr;
};

/* A JOB'S CLIENT ON A PROGRAM'S ASK NOT SAID SAFE ON THREADS. */
struct fzn_retention_view::hand {
	fzn_notebook_view_ask_t ask;
	void *ctx;
	std::shared_ptr<life> alive;
	std::shared_ptr<job> j;
};

fzn_retention_view::fzn_retention_view(fzn_notebook_view_ask_t ask, void *ask_ctx,
                                       QWidget *parent)
        : QWidget(parent), m_rpc(new fzn_gui_rpc), m_ask(ask), m_ask_ctx(ask_ctx), m_life(std::make_shared<life>())
{
	m_life->view = this;
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	auto *outer = new QVBoxLayout(this);
	/* ONE ABOVE THE OTHER, sec 1120: side by side they made the view 360 px,
	 * past a folding phone's 320 px cover screen. */
	auto *lists = new QVBoxLayout();
	auto *node_col = new QVBoxLayout();
	auto *estate_col = new QVBoxLayout();
	auto *node_buttons = new QHBoxLayout();
	auto *estate_buttons = new QHBoxLayout();

	m_rule = new QLineEdit(this);
	m_rule->setPlaceholderText(QStringLiteral("prune|keep PROGRAM|* [copy] [level=CEWNIVDT] "
	                                          "[subsystem=PATH] [text=MATCH] age|size|count N"));
	m_node = new QListWidget(this);
	m_estate = new QListWidget(this);
	m_add_node = new QPushButton(QStringLiteral("Add"), this);
	m_remove_node = new QPushButton(QStringLiteral("Remove"), this);
	m_add_estate = new QPushButton(QStringLiteral("Add"), this);
	m_remove_estate = new QPushButton(QStringLiteral("Remove"), this);
	m_refresh = new QPushButton(QStringLiteral("Refresh"), this);
	/* SPOKEN NAMES, sec 1120: the two Adds and the two Removes say which
	 * list they act on, and the rule line and lists are named. */
	m_rule->setAccessibleName(QStringLiteral("A retention rule"));
	m_node->setAccessibleName(QStringLiteral("This node's rules"));
	m_estate->setAccessibleName(QStringLiteral("The estate's rules"));
	m_add_node->setAccessibleName(QStringLiteral("Add to this node's rules"));
	m_remove_node->setAccessibleName(QStringLiteral("Remove from this node's rules"));
	m_add_estate->setAccessibleName(QStringLiteral("Add to the estate's rules"));
	m_remove_estate->setAccessibleName(QStringLiteral("Remove from the estate's rules"));
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);
	/* HEARD TOO, sec 2450, by who cannot see it change. */
	qtkit_announce_changes(m_status);
	m_estate_status = fzn_plain_label(this);
	m_estate_status->setWordWrap(true);
	qtkit_announce_changes(m_estate_status);
	/* SAID BEFORE THE CLICK: an estate rule is not this host's alone. */
	m_estate_note = fzn_plain_label(QStringLiteral("An estate rule applies on every host it reaches; "
	                                          "setting one needs a root or an admin."),
	                           this);
	m_estate_note->setWordWrap(true);

	node_col->addWidget(fzn_plain_label(QStringLiteral("This node's rules"), this));
	node_col->addWidget(m_node, 1);
	node_buttons->addWidget(m_add_node);
	node_buttons->addWidget(m_remove_node);
	node_buttons->addStretch(1);
	node_col->addLayout(node_buttons);
	node_col->addWidget(m_status);
	estate_col->addWidget(fzn_plain_label(QStringLiteral("The estate's rules"), this));
	estate_col->addWidget(m_estate, 1);
	estate_buttons->addWidget(m_add_estate);
	estate_buttons->addWidget(m_remove_estate);
	estate_buttons->addStretch(1);
	estate_col->addLayout(estate_buttons);
	estate_col->addWidget(m_estate_status);
	lists->addLayout(node_col, 1);
	lists->addLayout(estate_col, 1);
	/* A RULE MADE FROM CHOICES, sec 1804: the line took the grammar
	 * typed (`prune|keep PROGRAM|* [copy] [level=...]`), its placeholder
	 * the only help. The form writes the line as its choices change; the
	 * line stays, for a rule the form does not make. */
	auto *form_box = new QWidget(this);
	{
		auto *form = new QFormLayout(form_box);
		fzn_no_margins(form);
		static const char *const LEVELS[] = { "critical", "error", "warning", "note",
			                              "info",     "verbose", "debug",  "trace" };

		form->setRowWrapPolicy(QFormLayout::WrapLongRows);
		m_action = new fzn_combo_box(form_box);
		m_action->addItems({ QStringLiteral("Keep"), QStringLiteral("Prune") });
		m_action->setAccessibleName(QStringLiteral("Keep or prune"));
		form->addRow(QStringLiteral("What to do"), m_action);
		m_program = new QLineEdit(form_box);
		m_program->setPlaceholderText(QStringLiteral("every program"));
		m_program->setAccessibleName(QStringLiteral("Whose logs, a program's name"));
		form->addRow(QStringLiteral("Whose logs"), m_program);
		m_copy = new QCheckBox(QStringLiteral("The copies kept of other hosts' logs"), form_box);
		form->addRow(QString(), m_copy);
		auto *levels = new QWidget(form_box);
		/* TWO COLUMNS, so a phone's 320 px holds them. */
		auto *level_grid = new QGridLayout(levels);
		level_grid->setContentsMargins(0, 0, 0, 0); /* qtty-allow: none at all, in pixels or cells */
		for (int i = 0; i < 8; i++) {
			m_levels[i] = new QCheckBox(QString::fromLatin1(LEVELS[i]), levels);
			level_grid->addWidget(m_levels[i], i / 2, i % 2);
		}
		form->addRow(QStringLiteral("Only levels"), levels);
		m_subsystem = new QLineEdit(form_box);
		m_subsystem->setPlaceholderText(QStringLiteral("every subsystem"));
		m_subsystem->setAccessibleName(QStringLiteral("Only this subsystem and those below it"));
		form->addRow(QStringLiteral("Subsystem"), m_subsystem);
		m_match = new QLineEdit(form_box);
		m_match->setPlaceholderText(QStringLiteral("any text"));
		m_match->setAccessibleName(QStringLiteral("Only entries holding this text"));
		form->addRow(QStringLiteral("Holding"), m_match);
		auto *limit = new QWidget(form_box);
		/* TWO LINES WHERE ONE IS TOO WIDE: a finger's minus and plus are 48 px each (sec 2187). */
		auto *limit_row = new qtkit_flow_layout(limit, 0);
		m_limit = new fzn_combo_box(limit);
		m_limit->addItems({ QStringLiteral("For"), QStringLiteral("Up to"), QStringLiteral("The newest") });
		m_limit->setAccessibleName(QStringLiteral("By age, by size or by count"));
		m_amount = new QSpinBox(limit);
		m_amount->setRange(1, 1000000);
		m_amount->setValue(7);
		m_amount->setAccessibleName(QStringLiteral("How much"));
		m_unit = new fzn_combo_box(limit);
		m_unit->setAccessibleName(QStringLiteral("In what unit"));
		limit_row->addWidget(m_limit);
		limit_row->addWidget(m_amount);
		limit_row->addWidget(m_unit);
		form->addRow(QStringLiteral("How much"), limit);
		units_for_limit();
	}
	for (QLineEdit *e : { m_program, m_subsystem, m_match })
		connect(e, &QLineEdit::textEdited, this, [this]() { compose(); });
	for (QCheckBox *b : m_levels)
		connect(b, &QCheckBox::toggled, this, [this]() { compose(); });
	connect(m_copy, &QCheckBox::toggled, this, [this]() { compose(); });
	connect(m_action, QOverload<int>::of(&QComboBox::activated), this, [this]() { compose(); });
	connect(m_limit, QOverload<int>::of(&QComboBox::activated), this, [this]() {
		units_for_limit();
		compose();
	});
	connect(m_unit, QOverload<int>::of(&QComboBox::activated), this, [this]() { compose(); });
	connect(m_amount, QOverload<int>::of(&QSpinBox::valueChanged), this, [this]() { compose(); });
	/* ASKED FOR, as "More choices" is (sec 1717): open, the form is a
	 * dozen rows, and on an 80x24 terminal it pushed the estate's note off
	 * the screen (qtty_render_test). Closed, the view is as it was.
	 * BESIDE THE LINE, not on a row of its own: one row more did the same. */
	auto *make = new QCheckBox(QStringLiteral("From choices"), this);
	make->setAccessibleName(QStringLiteral("Make a rule from choices"));
	form_box->hide();
	connect(make, &QCheckBox::toggled, form_box, &QWidget::setVisible);
	auto *line = new QHBoxLayout;
	line->addWidget(m_rule, 1);
	line->addWidget(make);
	/* WHAT IT WEIGHS, sec 2069: under the line, read before the click. */
	m_weigh = fzn_plain_label(this);
	m_weigh->setWordWrap(true);
	m_weigh->hide();
	m_weigh_soon = new QTimer(this);
	m_weigh_soon->setSingleShot(true);
	m_weigh_soon->setInterval(400);
	connect(m_weigh_soon, &QTimer::timeout, this, [this]() { weigh_now(); });
	fzn_watch_typed(m_rule, { m_node, m_estate }, Qt::DisplayRole);
	connect(m_rule, &QLineEdit::textChanged, this, [this]() {
		m_confirm.clear();
		m_weigh_soon->start();
	});
	outer->addWidget(form_box);
	outer->addLayout(line);
	outer->addWidget(m_weigh);
	outer->addLayout(lists, 1);
	/* FULL WIDTH, so it is read whole at any width. */
	outer->addWidget(m_estate_note);
	outer->addWidget(m_refresh, 0, Qt::AlignLeft);
	/* WHAT EACH RULE COSTS, sec 2081: below the rules it is about. */
	{
		/* TWO BY TWO, so a phone's 320 px holds them. */
		auto *load_buttons = new QGridLayout();

		m_load = new QListWidget(this);
		m_load->setAccessibleName(tr("What each rule costs"));
		m_load->setWordWrap(true);
		m_evaluate = new QPushButton(tr("Evaluate"), this);
		m_evaluate->setAccessibleName(tr("Weigh every rule in force again"));
		m_suspend = new QPushButton(tr("Suspend"), this);
		m_suspend->setAccessibleName(tr("Suspend the rule chosen on every host"));
		m_resume = new QPushButton(tr("Resume"), this);
		m_resume->setAccessibleName(tr("Let the rule chosen run again"));
		m_keep = new QPushButton(tr("Keep running"), this);
		m_keep->setAccessibleName(tr("Never suspend the rule chosen for its load"));
		m_load_status = fzn_plain_label(this);
		m_load_status->setWordWrap(true);
		load_buttons->addWidget(m_evaluate, 0, 0);
		load_buttons->addWidget(m_keep, 0, 1);
		load_buttons->addWidget(m_suspend, 1, 0);
		load_buttons->addWidget(m_resume, 1, 1);
		load_buttons->setColumnStretch(2, 1);
		outer->addWidget(fzn_plain_label(tr("What each rule costs"), this));
		outer->addWidget(m_load, 1);
		outer->addLayout(load_buttons);
		outer->addWidget(m_load_status);
		connect(m_evaluate, &QPushButton::clicked, this, [this]() { evaluate_now(); });
		connect(m_suspend, &QPushButton::clicked, this, [this]() { suspend(m_load->currentRow()); });
		connect(m_resume, &QPushButton::clicked, this, [this]() { resume(m_load->currentRow()); });
		connect(m_keep, &QPushButton::clicked, this, [this]() { keep_running(m_load->currentRow(), true); });
	}

	connect(m_add_node, &QPushButton::clicked, this, [this]() { add(false); });
	connect(m_remove_node, &QPushButton::clicked, this, [this]() { remove(false); });
	connect(m_add_estate, &QPushButton::clicked, this, [this]() { add(true); });
	connect(m_remove_estate, &QPushButton::clicked, this, [this]() { remove(true); });
	connect(m_refresh, &QPushButton::clicked, this, [this]() { refresh(); });
	refresh();
	evaluate_now();
	fzn_tab_as_read(this);
}

fzn_retention_view::~fzn_retention_view()
{
	/* A THREAD STILL ASKING posts nothing to a view gone. */
	{
		std::lock_guard<std::mutex> hold(m_life->lock);
		m_life->view = nullptr;
	}
	if (m_job)
		m_job->stop = true;
	if (m_load_job)
		m_load_job->stop = true;
	delete m_rpc;
}

void fzn_retention_view::ask_from_threads(bool safe) { m_ask_threads = safe; }

bool fzn_retention_view::busy() const { return m_job != nullptr; }

QString fzn_retention_view::weighed() const { return m_weigh->text(); }

/* ---- asked off the window's thread, sec 2069 (the shape of sec 2030) ---- */

/* `work` RUNS ON A THREAD OF ITS OWN with a client of its own on the view's
 * ask, touches no widget, and gives back what the window does with what it
 * found, posted to the view. One at a time: a newer asking stops the older,
 * whose answer is then not shown. Whether a thread could be started. */
bool fzn_retention_view::run(work_fn work, std::shared_ptr<job> &slot)
{
	auto j = std::make_shared<job>();
	auto rpc = std::make_shared<fzn_gui_rpc>();
	std::shared_ptr<life> alive = m_life;
	std::shared_ptr<hand> handed;

	fzn_gui_rpc_init(rpc.get(), m_ask, m_ask_ctx);
	if (m_ask && !m_ask_threads && !rpc->c.node_socket[0]) {
		handed = std::make_shared<hand>();
		handed->ask = m_ask;
		handed->ctx = m_ask_ctx;
		handed->alive = alive;
		handed->j = j;
		rpc->c.answer = window_answer;
		rpc->c.answer_ctx = handed.get();
	}
	if (slot)
		slot->stop = true;
	slot = j;
	try {
		std::thread([j, rpc, alive, handed, work]() {
			std::function<void()> land;
			try {
				land = work(rpc.get());
			} catch (...) {
				land = nullptr;
			}
			std::lock_guard<std::mutex> hold(alive->lock);
			if (fzn_retention_view *v = alive->view)
				QMetaObject::invokeMethod(
				        v, [v, j, land]() { v->landed(j, land); }, Qt::QueuedConnection);
		}).detach();
	} catch (...) {
		slot.reset();
		return false;
	}
	return true;
}

/* A LINE ASKED ON THE WINDOW'S THREAD for a job: posted there and waited for
 * here until it is answered, the job is stopped, or the view is gone. */
int fzn_retention_view::window_answer(void *ctx, const char *verb, const char *arg, size_t arg_len, uint8_t *reply,
                                      size_t reply_cap, size_t *reply_len)
{
	struct waited {
		std::mutex lock;
		std::condition_variable cv;
		bool done = false;
		std::vector<char> out;
	};
	auto *h = static_cast<hand *>(ctx);
	auto w = std::make_shared<waited>();
	char line[FZN_RPC_REPLY_MAX];
	const int n = arg_len ? snprintf(line, sizeof line, "%s %.*s", verb, (int)arg_len, arg)
	                      : snprintf(line, sizeof line, "%s", verb);

	if (n < 0 || (size_t)n >= sizeof line)
		return FZN_RPC_ERR_MALFORMED;
	{
		std::lock_guard<std::mutex> hold(h->alive->lock);
		fzn_retention_view *v = h->alive->view;
		if (!v)
			return FZN_RPC_ERR_SEND_FAILED;
		const std::string asked(line);
		const std::shared_ptr<job> j = h->j;
		const fzn_notebook_view_ask_t ask = h->ask;
		void *const ask_ctx = h->ctx;
		QMetaObject::invokeMethod(
		        v,
		        [w, j, ask, ask_ctx, asked, reply_cap]() {
			        std::vector<char> got(reply_cap);
			        const size_t len = j->stop ? 0 : ask(ask_ctx, asked.c_str(), got.data(), reply_cap);

			        got.resize(qMin(len, reply_cap));
			        std::lock_guard<std::mutex> hold(w->lock);
			        w->out = std::move(got);
			        w->done = true;
			        w->cv.notify_all();
		        },
		        Qt::QueuedConnection);
	}
	for (;;) {
		{
			std::unique_lock<std::mutex> hold(w->lock);
			if (w->cv.wait_for(hold, std::chrono::milliseconds(50), [&]() { return w->done; }))
				break;
		}
		if (h->j->stop)
			return FZN_RPC_ERR_SEND_FAILED;
		std::lock_guard<std::mutex> hold(h->alive->lock);
		if (!h->alive->view)
			return FZN_RPC_ERR_SEND_FAILED;
	}
	std::lock_guard<std::mutex> hold(w->lock);
	size_t got = w->out.size();
	if (!got)
		return FZN_RPC_ERR_SEND_FAILED;
	memcpy(reply, w->out.data(), got);
	while (got && (reply[got - 1] == '\n' || reply[got - 1] == '\r'))
		got--;
	*reply_len = got;
	return FZN_RPC_OK;
}

/* WHAT A JOB FOUND, on the window's thread: dropped where it was stopped. */
void fzn_retention_view::landed(const std::shared_ptr<job> &j, const std::function<void()> &land)
{
	if (j->stop || (m_job != j && m_load_job != j))
		return;
	(m_job == j ? m_job : m_load_job).reset();
	if (land)
		land();
}

/* ---- what a rule weighs, sec 2069 ---------------------------------------- */

/* ONE SCOPE'S ESTIMATE IN WORDS. */
QString fzn_retention_view::weigh_words(const fzn_rpc_weigh_t &w, bool estate) const
{
	QString out;

	if (!w.weighed)
		return tr("Not weighed: this host holds nothing of that kind to weigh it by.");
	if (estate)
		out = tr("For the estate: on %1 of %2, it would hold %3, where it holds %4")
		              .arg(w.reached_hosts)
		              .arg(fzn_count_words((int)qMin<uint64_t>(w.hosts, INT32_MAX), "host", "hosts"),
		                   fzn_size_words(w.stored_then), fzn_size_words(w.stored_now));
	else
		out = tr("For this host: it would hold %1, where it holds %2")
		              .arg(fzn_size_words(w.here_then), fzn_size_words(w.here_now));
	if (estate && (w.moved_then || w.moved_now))
		out += tr(", and move %1 a day between hosts, where it moves %2")
		               .arg(fzn_size_words(w.moved_then), fzn_size_words(w.moved_now));
	if (w.grows_then)
		out += tr(", growing %1 a day without end").arg(fzn_size_words(w.grows_then));
	if (w.gone)
		out += tr("; %1 here would go at once").arg(fzn_size_words(w.gone));
	out += QLatin1Char('.');
	if (w.bound)
		out += tr(" At most: it chooses lines, weighed as whole segments.");
	if (w.heavy)
		out += tr(" Too heavy: past the estate's bound of %1 more held and %2 more moved a day.")
		               .arg(fzn_size_words(w.stored_max), fzn_size_words(w.moved_max));
	return out;
}

/* THE RULE ON THE LINE, weighed for this host and for the estate, off the
 * window's thread; nothing changed. Whether it was asked. */
bool fzn_retention_view::weigh_now()
{
	const QString rule = m_rule->text().trimmed();

	m_weigh_soon->stop();
	if (rule.isEmpty()) {
		if (m_job)
			m_job->stop = true;
		m_job.reset();
		m_weigh->clear();
		m_weigh->hide();
		m_weighed_rule.clear();
		return false;
	}
	const QByteArray bytes = rule.toUtf8();
	return run([this, rule, bytes](fzn_gui_rpc *rpc) -> std::function<void()> {
		auto got = std::make_shared<std::vector<fzn_rpc_weigh_t>>(2);
		int rc[2];
		QString why;

		for (int estate = 0; estate < 2; estate++) {
			rc[estate] = fzn_rpc_rule_weigh(&rpc->c, estate, bytes.constData(), (size_t)bytes.size(), &(*got)[estate]);
			if (rc[estate] != FZN_RPC_OK && why.isEmpty())
				why = QString::fromUtf8(fzn_gui_rpc_silent(rpc));
		}
		return [this, rule, got, rc0 = rc[0], rc1 = rc[1], why]() {
			if (m_rule->text().trimmed() != rule)
				return;
			m_weighed_rule = rule;
			m_weighed_ok[0] = rc0 == FZN_RPC_OK;
			m_weighed_ok[1] = rc1 == FZN_RPC_OK;
			m_weighed[0] = (*got)[0];
			m_weighed[1] = (*got)[1];
			QStringList said;
			if (m_weighed_ok[0])
				said << weigh_words(m_weighed[0], false);
			if (m_weighed_ok[1] && m_weighed[1].weighed)
				said << weigh_words(m_weighed[1], true);
			m_weigh->setText(said.isEmpty() ? tr("Not weighed: %1")
			                                          .arg(why.isEmpty() ? tr("the node did not answer.") : why)
			                                : said.join(QLatin1Char('\n')));
			m_weigh->show();
		};
	});
}

/* ---- what each rule costs, sec 2081 ------------------------------------- */

namespace {
/* ONE RULE AS THE LIST SAYS IT, and its id. */
struct load_row {
	QString id, text;
	int state;
};
}

static QString held_words(uint64_t us)
{
	return QStringLiteral("%1 s").arg((double)us / 1e6, 0, 'f', us < 10000000u ? 1 : 0);
}

bool fzn_retention_view::evaluating() const { return m_load_job != nullptr; }

QString fzn_retention_view::load_status() const { return m_load_status->text(); }

QStringList fzn_retention_view::load_rules() const
{
	QStringList out;

	for (int i = 0; i < m_load->count(); i++)
		out << m_load->item(i)->text();
	return out;
}

/* EVERY RULE IN FORCE WEIGHED, beside its load and its budget, off the window's thread: a word
 * while it weighs, which may take a second or more on a busy host. */
bool fzn_retention_view::evaluate_now()
{
	m_load_status->setText(tr("Weighing every rule in force..."));
	m_evaluate->setEnabled(false);
	return run(
	        [this](fzn_gui_rpc *rpc) -> std::function<void()> {
		        struct got {
			        std::vector<fzn_rpc_rule_evaluated_t> rules;
			        std::vector<fzn_rpc_rule_budget_t> budgets;
		        };
		        auto g = std::make_shared<got>();
		        QString why;
		        const auto take_rule = [](void *ctx, const fzn_rpc_rule_evaluated_t *r) {
			        static_cast<got *>(ctx)->rules.push_back(*r);
			        return 1;
		        };
		        const auto take_budget = [](void *ctx, const fzn_rpc_rule_budget_t *r) {
			        static_cast<got *>(ctx)->budgets.push_back(*r);
			        return 1;
		        };
		        const int rc = fzn_rpc_rule_evaluate(&rpc->c, take_rule, g.get());
		        if (rc != FZN_RPC_OK)
			        why = QString::fromUtf8(fzn_gui_rpc_silent(rpc));
		        const bool answered = rpc->c.answered;
		        if (rc == FZN_RPC_OK)
			        (void)fzn_rpc_rule_budgets(&rpc->c, take_budget, g.get());
		        return [this, g, rc, why, answered]() {
			        const QString chosen = m_load->currentItem() ? m_load->currentItem()->data(Qt::UserRole).toString() : QString();
			        int heavy = 0, suspended = 0;

			        m_evaluate->setEnabled(true);
			        m_load_unheard = rc != FZN_RPC_OK && !answered;
			        if (rc != FZN_RPC_OK) {
				        m_load_status->setText(tr("Not evaluated: %1").arg(why.isEmpty() ? tr("the node did not answer.") : why));
				        return;
			        }
			        m_load->clear();
			        for (const fzn_rpc_rule_evaluated_t &r : g->rules) {
				        const fzn_rpc_rule_budget_t *b = nullptr;
				        QString line;

				        for (const fzn_rpc_rule_budget_t &x : g->budgets)
					        if (!strcmp(x.id, r.id) || !b)
						        b = &x;
				        if (r.state == 1)
					        line = tr("Heavy: ");
				        else if (r.state == 2)
					        line = tr("Suspended: ");
				        line += r.scope == 2 ? tr("%1 (no rule says so)").arg(QString::fromUtf8(r.rule))
				                : r.scope == 1 ? tr("%1 (the estate's)").arg(QString::fromUtf8(r.rule))
				                               : QString::fromUtf8(r.rule);
				        line += QLatin1Char('\n')
				                + tr("Here in the last day: moved %1, stored %2, held the rounds %3")
				                          .arg(fzn_size_words(r.moved), fzn_size_words(r.stored), held_words(r.held_us));
				        if (b)
					        line += tr("; one rule may move %1, store %2 and hold %3 a day")
					                        .arg(b->budget_moved ? fzn_size_words(b->budget_moved) : tr("any"),
					                             b->budget_stored ? fzn_size_words(b->budget_stored) : tr("any"),
					                             b->budget_held_us ? held_words(b->budget_held_us) : tr("any"));
				        line += QLatin1Char('.');
				        if (r.scope != 2 && r.weighed)
					        line += QLatin1Char('\n')
					                + tr("Weighed for the estate: it holds %1 more and moves %2 more a day")
					                          .arg(fzn_size_words(r.est_stored), fzn_size_words(r.est_moved))
					                + (r.est_grows ? tr(", growing %1 a day without end").arg(fzn_size_words(r.est_grows))
					                               : QString())
					                + QLatin1Char('.');
				        auto *item = new QListWidgetItem(line, m_load);
				        item->setData(Qt::UserRole, QString::fromLatin1(r.id));
				        if (QString::fromLatin1(r.id) == chosen)
					        m_load->setCurrentItem(item);
				        heavy += r.state == 1;
				        suspended += r.state == 2;
			        }
			        m_load_status->setText(
			                !m_load->count() ? tr("No rule is in force, and nothing made load.")
			                : heavy || suspended
			                        ? tr("%1: %2 heavy, %3 suspended. A rule far past its budget for long is suspended by itself.")
			                                  .arg(fzn_count_words(m_load->count(), "rule", "rules"))
			                                  .arg(heavy)
			                                  .arg(suspended)
			                        : tr("%1, each within its budget.").arg(fzn_count_words(m_load->count(), "rule", "rules")));
		        };
	        },
	        m_load_job);
}

/* THE RULE OF ROW `row` HELD OR LET GO (FZN_RPC_RULE_...), its refusal in the node's words. */
bool fzn_retention_view::hold(int row, int what)
{
	QListWidgetItem *item = row >= 0 && row < m_load->count() ? m_load->item(row) : nullptr;

	if (!item) {
		m_load_status->setText(tr("Choose a rule first."));
		return false;
	}
	const QByteArray id = item->data(Qt::UserRole).toString().toLatin1();
	if (fzn_rpc_rule_hold(&m_rpc->c, id.constData(), what) != FZN_RPC_OK) {
		const QString why = QString::fromUtf8(fzn_gui_rpc_silent(m_rpc));

		m_load_status->setText(why.isEmpty() ? tr("The node refused.") : why);
		return false;
	}
	evaluate_now();
	m_load_status->setText(what == FZN_RPC_RULE_SUSPEND
	                               ? tr("Suspended on every host: it asks and serves nothing new, and keeps what it holds.")
	                       : what == FZN_RPC_RULE_RESUME ? tr("Running again.")
	                       : what == FZN_RPC_RULE_KEEP   ? tr("Kept running, whatever its load.")
	                                                     : tr("Suspended by its load again if it runs far past its budget."));
	return true;
}

bool fzn_retention_view::suspend(int row) { return hold(row, FZN_RPC_RULE_SUSPEND); }

bool fzn_retention_view::resume(int row) { return hold(row, FZN_RPC_RULE_RESUME); }

bool fzn_retention_view::keep_running(int row, bool keep) { return hold(row, keep ? FZN_RPC_RULE_KEEP : FZN_RPC_RULE_UNKEEP); }

/* THE UNITS a limit takes: an age's, a size's, none for a count. */
void fzn_retention_view::units_for_limit()
{
	m_unit->clear();
	if (m_limit->currentIndex() == 0)
		m_unit->addItems({ QStringLiteral("days"), QStringLiteral("hours"), QStringLiteral("minutes") });
	else if (m_limit->currentIndex() == 1)
		m_unit->addItems({ QStringLiteral("MB"), QStringLiteral("GB"), QStringLiteral("KB") });
	m_unit->setVisible(m_limit->currentIndex() != 2);
}

/* A WORD OF THE RULE'S, its bytes below 0x21, `%`, `,` and 0x7f as %XX, so
 * the rule stays one line of words (log/retain.h). */
static QString rule_word(const QString &text)
{
	const QByteArray bytes = text.toUtf8();
	QString out;

	for (unsigned char b : bytes)
		out += (b < 0x21u || b == '%' || b == ',' || b == 0x7fu)
		               ? QLatin1Char('%') + QStringLiteral("%1").arg((unsigned)b, 2, 16, QLatin1Char('0')).toUpper()
		               : QString(QLatin1Char((char)b));
	return out;
}

QString fzn_retention_view::compose()
{
	static const char LETTERS[] = "CEWNIVDT";
	static const char *const AGE[] = { "d", "h", "m" }, *const SIZE[] = { "M", "G", "K" };
	QString level, rule;

	for (int i = 0; i < 8; i++)
		if (m_levels[i]->isChecked())
			level += QLatin1Char(LETTERS[i]);
	const QString program = m_program->text().trimmed();
	rule = QStringLiteral("%1 %2").arg(m_action->currentIndex() ? QStringLiteral("prune") : QStringLiteral("keep"),
	                                   program.isEmpty() ? QStringLiteral("*") : rule_word(program));
	if (m_copy->isChecked())
		rule += QStringLiteral(" copy");
	if (!level.isEmpty())
		rule += QStringLiteral(" level=") + level;
	if (!m_subsystem->text().trimmed().isEmpty())
		rule += QStringLiteral(" subsystem=") + rule_word(m_subsystem->text().trimmed());
	if (!m_match->text().isEmpty())
		rule += QStringLiteral(" text=") + rule_word(m_match->text());
	const int kind = m_limit->currentIndex(), unit = qMax(0, m_unit->currentIndex());
	rule += QStringLiteral(" %1 %2%3")
	                .arg(kind == 0 ? QStringLiteral("age") : kind == 1 ? QStringLiteral("size") : QStringLiteral("count"))
	                .arg(m_amount->value())
	                .arg(kind == 0 ? QLatin1String(AGE[unit]) : kind == 1 ? QLatin1String(SIZE[unit]) : QLatin1String(""));
	m_rule->setText(rule);
	return rule;
}

/* One set into its list, through the typed client (sec 1258). */
bool fzn_retention_view::fill(bool estate)
{
	QListWidget *list = estate ? m_estate : m_node;
	QLabel *status = estate ? m_estate_status : m_status;
	auto *rules = new fzn_rpc_rules_t;
	size_t i;

	qtkit_keep_place kept(list);
	/* THE ANSWER TO THE PERSON'S LAST ACT -- a refused rule in the node's
	 * words, "Type a rule first." -- stays over a host's poll until they
	 * act again or the rules themselves change (sec 1225's shape). */
	fzn_keep_answer answer(status);
	QStringList before;

	for (int at = 0; at < list->count(); at++)
		before << list->item(at)->text();
	list->clear();
	if (fzn_rpc_rules(&m_rpc->c, estate ? 1 : 0, rules) != FZN_RPC_OK) {
		const QString why = QString::fromUtf8(fzn_gui_rpc_silent(m_rpc));
		const bool silent = !m_rpc->c.answered;

		delete rules;
		status->setText(why.isEmpty() ? QStringLiteral("The node refused the listing.") : why);
		fzn_keep_answer::said(status);
		return !silent;
	}
	QStringList now;
	for (i = 0; i < rules->count; i++) {
		now << QString::fromUtf8(rules->rule[i]);
		list->addItem(now.last());
	}
	status->setText(rules->overflow ? QStringLiteral("%1, and more than this lists.").arg(fzn_count_words(list->count(), "rule", "rules"))
	                : list->count() ? fzn_count_words(list->count(), "rule", "rules") + QLatin1Char('.')
	                                : QStringLiteral("No rules."));
	delete rules;
	if (now != before)
		fzn_keep_answer::said(status);
	else
		answer.restore();
	return true;
}

bool fzn_retention_view::refresh()
{
	bool here = fill(false), estate = fill(true);

	/* NOBODY WAS THERE TO WEIGH THEM, sec 2202: a phone's window is made before its
	 * node has started, and its page said so until Evaluate was pressed. */
	if (m_load_unheard && !evaluating() && m_rpc->c.answered)
		(void)evaluate_now();
	return here && estate;
}

void fzn_retention_view::set_rule(const QString &rule)
{
	m_rule->setText(rule);
}

void fzn_retention_view::select(bool estate, int row)
{
	(estate ? m_estate : m_node)->setCurrentRow(row);
}

/* A RULE ADDED OR REMOVED, the node's refusal in its words. */
bool fzn_retention_view::change(bool estate, bool add, const QString &rule)
{
	QLabel *status = estate ? m_estate_status : m_status;
	const QByteArray bytes = rule.toUtf8();

	/* THE SECOND PRESS ON A RULE TOO HEAVY adds it anyway, sec 2069. */
	const bool forced = add && m_confirm == rule && m_confirm_estate == estate;

	if ((forced ? fzn_rpc_rule_add_forced(&m_rpc->c, estate ? 1 : 0, bytes.constData(), (size_t)bytes.size())
	            : fzn_rpc_rule_change(&m_rpc->c, estate ? 1 : 0, add ? 1 : 0, bytes.constData(), (size_t)bytes.size()))
	    != FZN_RPC_OK) {
		const QString why = QString::fromUtf8(fzn_gui_rpc_silent(m_rpc));

		/* REFUSED FOR ITS WEIGHT: the node's estimate, and the second press. */
		if (add && !forced && why.startsWith(QLatin1String("too heavy"))) {
			m_confirm = rule;
			m_confirm_estate = estate;
			status->setText(tr("%1 Press Add again to add it anyway.").arg(why));
			return false;
		}

		status->setText(why.isEmpty() ? (add ? QStringLiteral("The node refused the rule.")
		                                     : QStringLiteral("The node refused."))
		                              : why);
		return false;
	}
	m_confirm.clear();
	m_rule->clear();
	fzn_keep_answer::drop(status);
	fill(estate);
	return true;
}

bool fzn_retention_view::add(bool estate)
{
	const QString rule = m_rule->text().trimmed();

	if (rule.isEmpty()) {
		(estate ? m_estate_status : m_status)->setText(QStringLiteral("Type a rule first."));
		return false;
	}
	/* WEIGHED TOO HEAVY ALREADY: said, and not sent, until a second press. */
	if (rule == m_weighed_rule && m_weighed_ok[estate ? 1 : 0] && m_weighed[estate ? 1 : 0].heavy
	    && !(m_confirm == rule && m_confirm_estate == estate)) {
		m_confirm = rule;
		m_confirm_estate = estate;
		(estate ? m_estate_status : m_status)
		        ->setText(tr("%1 Press Add again to add it anyway.")
		                          .arg(weigh_words(m_weighed[estate ? 1 : 0], estate)));
		return false;
	}
	return change(estate, true, rule);
}

bool fzn_retention_view::remove(bool estate)
{
	QListWidget *list = estate ? m_estate : m_node;
	/* THE ROW SELECTED, when nothing is typed or it was chosen after (sec
	 * 2199): a listed rule is removed by the spelling the node listed it in. */
	const QString rule = fzn_typed_or_chosen(m_rule, list, Qt::DisplayRole);

	if (rule.isEmpty()) {
		(estate ? m_estate_status : m_status)->setText(QStringLiteral("Type or select a rule first."));
		return false;
	}
	return change(estate, false, rule);
}

QStringList fzn_retention_view::node_rules() const
{
	QStringList out;
	int i;

	for (i = 0; i < m_node->count(); i++)
		out << m_node->item(i)->text();
	return out;
}

QStringList fzn_retention_view::estate_rules() const
{
	QStringList out;
	int i;

	for (i = 0; i < m_estate->count(); i++)
		out << m_estate->item(i)->text();
	return out;
}

QString fzn_retention_view::status() const
{
	return m_status->text();
}

QString fzn_retention_view::estate_status() const
{
	return m_estate_status->text();
}
