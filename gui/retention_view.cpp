/* See retention_view.h. */

#include "retention_view.h"
#include "compact.h"
#include "count_words.h"
#include "plain_label.h"
#include "keep_place.h"
#include "rpc_ask.h"
#include "combo.h"

#include <QCheckBox>
#include <QFormLayout>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QSpinBox>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QVBoxLayout>

#include <cstring>

fzn_retention_view::fzn_retention_view(fzn_notebook_view_ask_t ask, void *ask_ctx,
                                       QWidget *parent)
        : QWidget(parent), m_rpc(new fzn_gui_rpc)
{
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
	m_estate_status = fzn_plain_label(this);
	m_estate_status->setWordWrap(true);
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
		auto *limit_row = new QHBoxLayout(limit);
		limit_row->setContentsMargins(0, 0, 0, 0); /* qtty-allow: none at all, in pixels or cells */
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
		limit_row->addWidget(m_amount, 1);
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
	outer->addWidget(form_box);
	outer->addLayout(line);
	outer->addLayout(lists, 1);
	/* FULL WIDTH, so it is read whole at any width. */
	outer->addWidget(m_estate_note);
	outer->addWidget(m_refresh, 0, Qt::AlignLeft);

	connect(m_add_node, &QPushButton::clicked, this, [this]() { add(false); });
	connect(m_remove_node, &QPushButton::clicked, this, [this]() { remove(false); });
	connect(m_add_estate, &QPushButton::clicked, this, [this]() { add(true); });
	connect(m_remove_estate, &QPushButton::clicked, this, [this]() { remove(true); });
	connect(m_refresh, &QPushButton::clicked, this, [this]() { refresh(); });
	refresh();
}

fzn_retention_view::~fzn_retention_view() { delete m_rpc; }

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

	fzn_keep_place kept(list);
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

	if (fzn_rpc_rule_change(&m_rpc->c, estate ? 1 : 0, add ? 1 : 0, bytes.constData(), (size_t)bytes.size())
	    != FZN_RPC_OK) {
		const QString why = QString::fromUtf8(fzn_gui_rpc_silent(m_rpc));

		status->setText(why.isEmpty() ? (add ? QStringLiteral("The node refused the rule.")
		                                     : QStringLiteral("The node refused."))
		                              : why);
		return false;
	}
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
	return change(estate, true, rule);
}

bool fzn_retention_view::remove(bool estate)
{
	QListWidget *list = estate ? m_estate : m_node;
	QString rule = m_rule->text().trimmed();

	/* THE ROW SELECTED, when nothing is typed: a listed rule is removed by
	 * the spelling the node listed it in. */
	if (rule.isEmpty() && list->currentItem())
		rule = list->currentItem()->text();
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
