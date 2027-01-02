/* The node's settings as a widget: gui/settings_view.h, sec 1103. */
#include "settings_view.h"
#include "tab_as_read.h"
#include "words_button.h"
#include "answer_near.h"
#include "plain_label.h"
#include "keep_place.h"
#include <qtkit/qtkit_list.h>
#include <qtkit/qtkit_sheet.h>
#include <qtkit/qtkit_wrapping_check.h>
#include "combo.h"

#include "rpc_ask.h"

#include <QCheckBox>
#include <QComboBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QHeaderView>
#include <QTreeWidget>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>

#include <stdlib.h>
#include <string.h>

struct fzn_settings_view::entry {
	fzn_rpc_config_schema_entry_t schema;
	unsigned set_at; /* as last read */
};

fzn_settings_view::fzn_settings_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc), m_entries(nullptr), m_count(0), m_shown(nullptr),
      m_shown_count(0), m_items(nullptr), m_keep(nullptr), m_keep_ctx(nullptr)
{
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);

	m_list = new QTreeWidget(this);
	m_list->setHeaderHidden(true);
	m_list->setColumnCount(1);
	m_value = new fzn_combo_box(this);
	/* NAMED FOR A SCREEN READER, sec 1120. */
	m_list->setAccessibleName(tr("Settings"));
	m_value->setAccessibleName(tr("The chosen setting's value"));
	/* A VALUE CHANGED BY THE PERSON, kept across a refresh (sec 1570);
	 * select() reads it in again and says it is not. */
	connect(m_value, &QComboBox::currentTextChanged, [this]() { m_edited = true; });
	m_where = fzn_plain_label(this);
	m_where->setWordWrap(true);
	m_notes = fzn_plain_label(this);
	m_notes->setWordWrap(true);
	m_apply = new QPushButton(tr("Apply"), this);
	m_refresh = new QPushButton(tr("Refresh"), this);
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);
	m_advanced = new qtkit_wrapping_check(tr("Show advanced"), this);
	m_reach = new fzn_words_button(tr("Has it reached my devices?"), this);
	m_reached = fzn_plain_label(this);
	m_reached->setWordWrap(true);

	/* REFRESH IS THE LIST'S, and beside the value it made the view wider than a
	 * phone's 320 px at a finger's sizes (sec 2187). */
	auto *top = new QHBoxLayout;
	top->addWidget(m_advanced);
	top->addStretch(1);
	top->addWidget(m_refresh);
	auto *row = new QHBoxLayout;
	row->addWidget(m_value, 1);
	row->addWidget(m_apply);
	auto *col = new QVBoxLayout(this);
	col->addLayout(top);
	col->addWidget(m_list, 1);
	col->addWidget(m_where);
	col->addLayout(row);
	col->addWidget(m_notes);
	col->addWidget(m_reach, 0, Qt::AlignLeft);
	col->addWidget(m_reached);
	col->addWidget(m_status);

	/* A GROUP'S OWN ROW CHOOSES NOTHING: only a setting's does. */
	connect(m_list, &QTreeWidget::currentItemChanged,
	        [this](QTreeWidgetItem *, QTreeWidgetItem *) {
		        int r = current_row();
		        if (r >= 0)
			        select(r);
	        });
	/* A SCREEN READER CHOOSES TOO, sec 1423: its double tap only selects. */
	qtkit_choose_by_screen_reader(m_list, nullptr);
	connect(m_apply, &QPushButton::clicked, [this]() { apply(); });
	connect(m_refresh, &QPushButton::clicked, [this]() { refresh(); });
	connect(m_advanced, &QCheckBox::toggled, [this](bool on) { show_advanced(on); });
	connect(m_reach, &QPushButton::clicked, [this]() { reach(); });
	m_value->setEnabled(false);
	m_apply->setEnabled(false);
	m_reach->setEnabled(false);
	/* AN ACT's ANSWER UNDER THE ACT, sec 1731. */
	fzn_answer_near(this, m_status);
	fzn_tab_as_read(this);
}

fzn_settings_view::~fzn_settings_view()
{
	delete[] m_entries;
	delete[] m_shown;
	delete[] m_items;
	delete m_rpc;
}

static QString failed_words(const fzn_gui_rpc *r)
{
	return QString::fromUtf8(fzn_gui_rpc_silent(r));
}

bool fzn_settings_view::refresh()
{
	/* A PAGE OF THE SCHEMA IS LARGE, so it lives on the heap for the read. */
	auto *schema = new fzn_rpc_config_schema_resp_t;
	/* WHAT IS CHOSEN AND TYPED, taken while the rows it names still exist
	 * (sec 1570): the arrays are made again below, and a host refreshing
	 * a shown page every two seconds took the person's choice and their
	 * half-typed value with every poll. */
	const QString key = chosen_key();
	const bool edited = m_edited;
	const QString typed = m_value->currentText();
	/* THE ANSWER TO THE LAST ACT KEPT across a refresh, sec 1733. */
	fzn_keep_answer answer(m_status);
	if (fzn_rpc_config_schema(&m_rpc->c, "", 0, schema) != FZN_RPC_OK) {
		/* NOTHING LEFT OF WHAT WAS READ BEFORE, sec 2024: the pages follow
		 * the machine chosen (sec 1834), so a schema unread may be another
		 * machine's, and the last one's settings, a value typed over one,
		 * and Apply wrote to it. */
		forget();
		m_status->setText(failed_words(m_rpc));
		fzn_keep_answer::said(m_status);
		delete schema;
		return m_rpc->c.answered;
	}
	delete[] m_entries;
	delete[] m_shown;
	m_count = (int)schema->count;
	m_entries = new entry[schema->count ? schema->count : 1];
	m_shown = new int[schema->count ? schema->count : 1];
	delete[] m_items;
	m_items = new QTreeWidgetItem *[schema->count ? schema->count : 1];
	for (size_t i = 0; i < schema->count; i++) {
		m_entries[i].schema = schema->entries[i];
		m_entries[i].set_at = 0;
	}
	m_status->setText(schema->truncated ? tr("More settings than one page shows.")
	                  : schema->count ? QString()
	                                  : tr("The node declares no settings."));
	delete schema;
	const bool filled = fill(key, edited, typed);
	if (filled)
		answer.restore();
	return filled;
}

/* THE LISTED ROWS: every setting, an advanced one only when asked for. */
bool fzn_settings_view::can_reach() const { return m_reach->isEnabled(); }

QString fzn_settings_view::chosen_key() const
{
	const int at = chosen_entry();
	return at < 0 ? QString() : QString::fromUtf8(m_entries[at].schema.key);
}

bool fzn_settings_view::fill(const QString &key, bool edited, const QString &typed)
{
	auto *kept = new qtkit_keep_place(m_list);

	m_list->blockSignals(true);
	m_list->clear();
	m_shown_count = 0;
	/* GROUP BY THE FIRST PART, each group where its first key falls, and the
	 * rows numbered in the order they are drawn. */
	QStringList order;
	for (int i = 0; i < m_count; i++) {
		QString key = QString::fromUtf8(m_entries[i].schema.key);
		QString group = key.section(QLatin1Char('.'), 0, 0);
		if (!order.contains(group))
			order << group;
	}
	for (const QString &group : order) {
		QTreeWidgetItem *head = nullptr;
		for (int i = 0; i < m_count; i++) {
			const fzn_rpc_config_schema_entry_t *e = &m_entries[i].schema;
			QString key = QString::fromUtf8(e->key);
			if (key.section(QLatin1Char('.'), 0, 0) != group)
				continue;
			if ((e->flags & FZN_SCHEMA_ADVANCED) && !m_advanced->isChecked())
				continue;
			/* THE HOST'S OWN RULE, said by its filter. */
			if (m_keep && !m_keep(m_keep_ctx, e->key))
				continue;
			/* NEVER PAST THE ARRAYS, which hold one row a setting. */
			if (m_shown_count >= m_count)
				break;
			if (!head) {
				head = new QTreeWidgetItem(m_list, { group });
				head->setFlags(Qt::ItemIsEnabled);
				head->setExpanded(true);
			}
			auto *item = new QTreeWidgetItem(head, { key + QStringLiteral(" -- ")
			                                         + QString::fromUtf8(e->summary) });
			m_items[m_shown_count] = item;
			m_shown[m_shown_count++] = i;
		}
	}
	m_list->expandAll();
	m_list->blockSignals(false);
	delete kept; /* the place put back here, before the choice is */
	/* THE SETTING CHOSEN, CHOSEN AGAIN by its key, read afresh, and what
	 * the person had typed over it put back (sec 1570). */
	for (int row = 0; !key.isEmpty() && row < m_shown_count; row++) {
		if (QString::fromUtf8(m_entries[m_shown[row]].schema.key) != key)
			continue;
		if (!select(row))
			break;
		if (edited) {
			choose(typed);
			m_edited = true;
		}
		return true;
	}
	unchosen();
	return true;
}

/* NO SETTING CHOSEN: nothing of one shown, nothing to apply. */
void fzn_settings_view::unchosen()
{
	m_value->clear();
	m_value->setEnabled(false);
	m_apply->setEnabled(false);
	m_reach->setEnabled(false);
	m_where->clear();
	m_notes->clear();
	m_reached->clear();
	m_edited = false;
}

void fzn_settings_view::forget()
{
	m_list->blockSignals(true);
	m_list->clear();
	m_list->blockSignals(false);
	m_count = 0;
	m_shown_count = 0;
	unchosen();
}

void fzn_settings_view::show_advanced(bool on)
{
	if (m_advanced->isChecked() != on) {
		m_advanced->setChecked(on); /* toggled() calls back here */
		return;
	}
	fill(chosen_key(), m_edited, m_value->currentText());
}

int fzn_settings_view::current_row() const
{
	QTreeWidgetItem *at = m_list->currentItem();
	for (int i = 0; at && i < m_shown_count; i++)
		if (m_items[i] == at)
			return i;
	return -1;
}

int fzn_settings_view::chosen_entry() const
{
	int row = current_row();
	return row >= 0 ? m_shown[row] : -1;
}

void fzn_settings_view::set_filter(keep_fn keep, void *ctx)
{
	const QString key = chosen_key();
	m_keep = keep;
	m_keep_ctx = ctx;
	fill(key, m_edited, m_value->currentText());
}

QStringList fzn_settings_view::groups() const
{
	QStringList out;
	for (int i = 0; i < m_list->topLevelItemCount(); i++)
		out << m_list->topLevelItem(i)->text(0);
	return out;
}

bool fzn_settings_view::reach()
{
	int at = chosen_entry();
	if (at < 0)
		return false;
	const fzn_rpc_config_schema_entry_t *e = &m_entries[at].schema;
	/* A HOST'S OWN SETTING never leaves it, which the schema says already. */
	if (!(e->scopes & FZN_SCHEMA_ESTATE)) {
		m_reached->setText(tr("This setting is this host's own; other devices do not hold it."));
		return true;
	}
	auto *got = new fzn_rpc_config_status_resp_t;
	if (fzn_rpc_config_status(&m_rpc->c, e->key, e->key_len, nullptr, 0, got) != FZN_RPC_OK) {
		/* A HOST'S OWN SETTING IS SAID SO in the node's words. */
		m_reached->setText(failed_words(m_rpc));
		delete got;
		return m_rpc->c.answered;
	}
	QStringList said;
	said << tr("This host is at version %1.").arg(got->local_seq);
	for (size_t i = 0; i < got->count; i++) {
		const fzn_rpc_config_status_row_t *r = &got->rows[i];
		QString who = QString::fromUtf8(r->name, (int)r->name_len);
		said << (r->acked >= got->local_seq ? tr("%1 has it.").arg(who)
		         : r->acked                 ? tr("%1 is behind, at %2.").arg(who).arg(r->acked)
		                                    : tr("%1 has not heard yet.").arg(who));
	}
	if (!got->count)
		said << tr("No other device holds it.");
	m_reached->setText(said.join(QLatin1Char(' ')));
	delete got;
	return true;
}

bool fzn_settings_view::select(int row)
{
	if (row < 0 || row >= m_shown_count)
		return false;
	if (current_row() != row) {
		m_list->blockSignals(true);
		m_list->setCurrentItem(m_items[row]);
		m_list->blockSignals(false);
	}
	entry *en = &m_entries[m_shown[row]];
	const fzn_rpc_config_schema_entry_t *e = &en->schema;
	fzn_rpc_config_get_resp_t got;
	if (fzn_rpc_config_get(&m_rpc->c, e->key, e->key_len, &got) != FZN_RPC_OK) {
		/* THE LAST ONE'S VALUE NOT LEFT UNDER THIS ONE, sec 2024: shown
		 * with Apply, which wrote it to this key. */
		unchosen();
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	en->set_at = got.set_at;
	const bool sensitive = e->flags & FZN_SCHEMA_SENSITIVE;
	const QString def = QString::fromUtf8(e->default_value);

	/* THE DEFAULT IS A CHOICE, FIRST, AND SAYS WHAT IT IS NOW. */
	m_value->clear();
	m_value->addItem(sensitive || def.isEmpty() ? tr("Default") : tr("Default (%1)").arg(def));
	m_value->setEditable(e->type != FZN_SCHEMA_FLAG);
	if (e->type == FZN_SCHEMA_FLAG)
		m_value->addItems({ QStringLiteral("on"), QStringLiteral("off") });
	if (!got.set_at)
		m_value->setCurrentIndex(0);
	else if (e->type == FZN_SCHEMA_FLAG)
		m_value->setCurrentIndex(m_value->findText(QString::fromUtf8(got.value)));
	else
		/* A SENSITIVE ONE ARRIVES EMPTY: the client withholds it (rpc.c). */
		m_value->setEditText(QString::fromUtf8(got.value));
	m_value->setEnabled(true);
	m_apply->setEnabled(true);
	m_reach->setEnabled(true);
	m_edited = false;
	m_reached->clear();

	m_where->setText(got.set_at == FZN_SCHEMA_HOST     ? tr("Set on this host.")
	                 : got.set_at == FZN_SCHEMA_ESTATE ? tr("Set above this host, for its group or "
	                                                        "the whole estate.")
	                                                   : tr("Following the default."));

	QStringList notes;
	const QString unit = QString::fromUtf8(e->unit);
	if (e->type == FZN_SCHEMA_COUNT && e->max)
		notes << tr("%1 to %2 %3").arg(e->min).arg(e->max).arg(unit).trimmed();
	else if (e->type == FZN_SCHEMA_DURATION && e->max)
		notes << tr("A duration, %1 s to %2 s.").arg(e->min).arg(e->max);
	if (e->flags & FZN_SCHEMA_RESTART)
		notes << tr("Takes effect after a restart.");
	if (e->flags & FZN_SCHEMA_ADVERTISED)
		notes << tr("Peers can see this value.");
	if (sensitive)
		notes << (got.configured ? tr("A value is set; it is not shown.") : tr("No value is set."));
	m_notes->setText(notes.join(QLatin1Char(' ')));
	m_status->clear();
	return true;
}

void fzn_settings_view::choose(const QString &value)
{
	int at = m_value->findText(value);
	if (at >= 0)
		m_value->setCurrentIndex(at);
	else if (m_value->isEditable())
		m_value->setEditText(value);
}

/* WHAT AN ACT CAME TO, said and told the host's log (sec 1565), as the
 * contacts and hosts views do (sec 1553). */
void fzn_settings_view::say(const QString &words)
{
	m_status->setText(words);
	if (m_log && !words.isEmpty())
		m_log(words);
}

void fzn_settings_view::on_log(std::function<void(const QString &line)> log) { m_log = std::move(log); }

bool fzn_settings_view::apply()
{
	int row = current_row();
	int at = chosen_entry();
	if (at < 0)
		return false;
	/* NOTHING READ, NOTHING WRITTEN (sec 2024): a row whose value did not
	 * read holds none, and an empty box read as "Default" was a clear. */
	if (!m_apply->isEnabled()) {
		say(tr("%1 was not read; choose it again.").arg(QString::fromUtf8(m_entries[at].schema.key)));
		return false;
	}
	const fzn_rpc_config_schema_entry_t *e = &m_entries[at].schema;
	const bool follow = m_value->currentText() == m_value->itemText(0);
	int rc;
	int restart = 0;

	/* FOLLOWING IS A CLEAR, and the node makes it mean what "Default (X)" says
	 * (sec 2117): for a key the host's profile names, X is the product's value
	 * (the schema row says it), written back as the profile's own and moved by
	 * its next revision. "off" chosen is a value, and stands. */
	if (follow) {
		rc = fzn_rpc_config_clear(&m_rpc->c, e->key, e->key_len);
	} else {
		QByteArray v = m_value->currentText().toUtf8();
		if (v.isEmpty()) {
			say(tr("Type a value, or choose the default."));
			return false;
		}
		rc = fzn_rpc_config_set(&m_rpc->c, e->key, e->key_len, v.constData(), (size_t)v.size(),
		                        nullptr, 0, &restart);
	}
	if (rc != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	const bool held = m_rpc->c.held;
	const QString key = QString::fromUtf8(e->key, (int)e->key_len);
	select(row);
	/* A VALUE THAT WAITS FOR A RESTART says so (sec 1565): otherwise it
	 * looks like one that did not take. The schema's flag decides it: the
	 * client's `restart` out-parameter is never set by any reply. */
	const bool waits = restart || (e->flags & FZN_SCHEMA_RESTART);
	say(held      ? tr("%1: taken; it is written within about a second.").arg(key)
	    : follow  ? tr("%1: following the default.").arg(key)
	    : waits   ? tr("%1: set; it takes effect when the node restarts.").arg(key)
	              : tr("%1: set.").arg(key));
	/* A HELD WRITE READ AGAIN once it lands (sec 1565): the newest held
	 * value is written about a second later, so the read just made shows
	 * the last one. */
	if (held) {
		/* BY ITS KEY, sec 2199, whose row a find or a refresh moves; and not
		 * over another value begun since, which it took away as it was typed. */
		QTimer::singleShot(1500, this, [this, key]() {
			const int at = (int)keys().indexOf(key);

			if (at >= 0 && current_row() == at && !m_edited)
				(void)select(at);
		});
	}
	return true;
}

QStringList fzn_settings_view::keys() const
{
	QStringList out;
	for (int i = 0; i < m_shown_count; i++)
		out << QString::fromUtf8(m_entries[m_shown[i]].schema.key);
	return out;
}

QStringList fzn_settings_view::offered() const
{
	QStringList out;
	for (int i = 0; i < m_value->count(); i++)
		out << m_value->itemText(i);
	return out;
}

QString fzn_settings_view::chosen() const { return m_value->currentText(); }
QString fzn_settings_view::where() const { return m_where->text(); }
QString fzn_settings_view::notes() const { return m_notes->text(); }
QString fzn_settings_view::status() const { return m_status->text(); }
QString fzn_settings_view::reached() const { return m_reached->text(); }
