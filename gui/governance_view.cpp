/* See governance_view.h. */

#include "governance_view.h"
#include "compact.h"
#include "count_words.h"
#include "plain_label.h"
#include <qtkit/qtkit_flow_layout.h>
#include "keep_place.h"
#include <qtkit/qtkit_list.h>
#include "combo.h"
#include "rpc_ask.h"
#include "tab_as_read.h"

#include <QComboBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QSpinBox>
#include <QTabWidget>
#include <QVBoxLayout>

#include <vector>


static QString short_key(const QString &key)
{
	return key.size() > 16 ? key.left(16) + QStringLiteral("...") : key;
}

/* A row showing `text`, acting on `full`. */
static void add_row(QListWidget *list, const QString &text, const QString &full)
{
	auto *item = new QListWidgetItem(text, list);

	item->setData(Qt::UserRole, full);
	item->setToolTip(full);
}

/* A PART IS A TAB, so each fits a terminal's 24 rows and a small window: five
 * lists one above the other did not (qtty_render_test). */
static QVBoxLayout *part(QTabWidget *tabs, const QString &title)
{
	auto *page = new QWidget(tabs);
	auto *col = new QVBoxLayout(page);

	tabs->addTab(page, title);
	return col;
}

/* THE TAB'S TITLE WITH ITS COUNT, when there is one to wait on. */
static void titled(QTabWidget *tabs, int tab, const char *title, int count)
{
	tabs->setTabText(tab, count > 0 ? QStringLiteral("%1 (%2)").arg(QLatin1String(title)).arg(count)
	                                : QLatin1String(title));
}

/* SAID BEFORE THE CLICK, wrapped so it is read whole at any width. */
static QLabel *note_label(QWidget *owner, const QString &text)
{
	auto *l = fzn_plain_label(text, owner);

	l->setWordWrap(true);
	return l;
}

static QLabel *status_label(QWidget *owner)
{
	auto *l = fzn_plain_label(owner);

	l->setWordWrap(true);
	return l;
}

fzn_governance_view::fzn_governance_view(fzn_notebook_view_ask_t ask, void *ask_ctx,
                                         QWidget *parent)
        : QWidget(parent), m_rpc(new fzn_gui_rpc), m_k_held(0)
{
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	auto *outer = new QVBoxLayout(this);
	QVBoxLayout *col;
	QHBoxLayout *row;

	m_key = new QLineEdit(this);
	m_key->setPlaceholderText(QStringLiteral("a key, 64 hex digits -- or select a row"));
	outer->addWidget(m_key);
	m_tabs = new QTabWidget(this);
	outer->addWidget(m_tabs, 1);

	/* THE ROOTS AND k. */
	col = part(m_tabs, QStringLiteral("Roots"));
	m_roots = new QListWidget(this);
	m_k = new QSpinBox(this);
	m_k->setRange(1, 255);
	m_k->setAccessibleName(QStringLiteral("Votes needed to revoke a device"));
	m_add_root = new QPushButton(QStringLiteral("Add root"), this);
	m_remove_root = new QPushButton(QStringLiteral("Remove root"), this);
	m_set_k = new QPushButton(QStringLiteral("Set"), this);
	m_set_k->setAccessibleName(QStringLiteral("Set the votes needed to revoke a device"));
	m_roots_status = status_label(this);
	col->addWidget(m_roots, 1);
	/* TWO ROWS, sec 1041: the roots' buttons, then k -- on one, the view was 60
	 * px wider than a folding phone's 320 px cover screen. */
	row = new QHBoxLayout();
	row->addWidget(m_add_root);
	row->addWidget(m_remove_root);
	row->addStretch(1);
	col->addLayout(row);
	/* IN A PERSON'S WORDS, sec 1805: "k = 2" and "Set k" were the
	 * protocol's letter, explained only by the line under them. */
	/* TWO LINES WHERE ONE IS TOO WIDE: a finger's minus and plus are 48 px each (sec 2187). */
	auto *votes = new qtkit_flow_layout(nullptr, 0);
	votes->addWidget(fzn_plain_label(QStringLiteral("Votes to revoke:"), this));
	votes->addWidget(m_k);
	votes->addWidget(m_set_k);
	col->addLayout(votes);
	/* SAID BEFORE THE CLICK. */
	/* ONE LINE ON AN 80x24 TERMINAL (qtty_render_test): the label beside
	 * the number says what it is. */
	col->addWidget(note_label(this, QStringLiteral("Changing the roots or the votes needs a root.")));
	col->addWidget(m_roots_status);

	/* THE VOTES HELD. */
	col = part(m_tabs, QStringLiteral("Votes"));
	m_votes = new QListWidget(this);
	m_vote = new QPushButton(QStringLiteral("Add this host's vote..."), this);
	m_withdraw = new QPushButton(QStringLiteral("Withdraw this host's vote..."), this);
	m_vote_bar = new QWidget(this);
	{
		auto *bar = new QHBoxLayout(m_vote_bar);
		fzn_no_margins(bar);
		auto *yes = m_vote_yes = new QPushButton(QStringLiteral("Vote"), m_vote_bar);
		auto *no = new QPushButton(QStringLiteral("Cancel"), m_vote_bar);

		m_vote_question = fzn_plain_label(m_vote_bar);
		m_vote_question->setWordWrap(true);
		bar->addWidget(m_vote_question, 1);
		bar->addWidget(yes);
		bar->addWidget(no);
		connect(yes, &QPushButton::clicked, this, [this]() {
			if (m_vote_bar->property("withdraw").toBool())
				withdraw();
			else
				vote();
		});
		connect(no, &QPushButton::clicked, this, [this]() { cancel_vote(); });
	}
	m_vote_bar->hide();
	m_votes_status = status_label(this);
	m_setting_votes = new QListWidget(this);
	m_vote_setting = new QPushButton(QStringLiteral("Vote for this value too"), this);
	col->addWidget(m_votes, 1);
	/* ONE A ROW: side by side the two were wider than a 320 px screen. */
	col->addWidget(m_vote);
	col->addWidget(m_withdraw);
	col->addWidget(m_vote_bar);
	col->addWidget(m_setting_votes, 1);
	col->addWidget(m_vote_setting);
	col->addWidget(m_votes_status);

	/* THE SUCCESSIONS. */
	col = part(m_tabs, QStringLiteral("Re-keys"));
	m_successions = new QListWidget(this);
	m_confirm_succession = new QPushButton(QStringLiteral("Confirm re-key"), this);
	m_successions_status = status_label(this);
	col->addWidget(m_successions, 1);
	col->addWidget(m_confirm_succession, 0, Qt::AlignLeft);
	/* A DEVICE REPLACED, sec 1716: said before the choice, and asked
	 * before it is done -- it votes the lost one revoked. */
	col->addWidget(note_label(this, QStringLiteral("A device lost or reset, and set up again: say which "
	                                               "of your hosts took its place, and its contacts and "
	                                               "shares carry over.")));
	m_lost = new fzn_combo_box(this);
	m_successor = new fzn_combo_box(this);
	m_lost->setAccessibleName(QStringLiteral("The device lost or reset"));
	m_successor->setAccessibleName(QStringLiteral("The host that took its place"));
	m_lost->setPlaceholderText(QStringLiteral("Choose the device lost"));
	m_successor->setPlaceholderText(QStringLiteral("Choose the host in its place"));
	m_replace = new QPushButton(QStringLiteral("Replace..."), this);
	{
		auto *form = new QFormLayout();
		form->setRowWrapPolicy(QFormLayout::WrapLongRows);
		form->addRow(QStringLiteral("Lost"), m_lost);
		form->addRow(QStringLiteral("Now"), m_successor);
		col->addLayout(form);
	}
	row = new QHBoxLayout();
	row->addWidget(m_replace);
	row->addStretch(1);
	col->addLayout(row);
	m_replace_bar = new QWidget(this);
	{
		/* THE QUESTION ABOVE ITS ANSWERS: beside them, a phone's width
		 * left it a word a line. */
		auto *bar = new QVBoxLayout(m_replace_bar);
		fzn_no_margins(bar);
		auto *answers = new QHBoxLayout();
		auto *yes = new QPushButton(QStringLiteral("Replace"), m_replace_bar);
		auto *no = new QPushButton(QStringLiteral("Cancel"), m_replace_bar);
		/* SAID APART FROM THE VOTE'S CANCEL, to a screen reader too. */
		no->setAccessibleName(QStringLiteral("Cancel replacing"));

		m_replace_question = fzn_plain_label(m_replace_bar);
		m_replace_question->setWordWrap(true);
		bar->addWidget(m_replace_question);
		answers->addWidget(yes);
		answers->addWidget(no);
		answers->addStretch(1);
		bar->addLayout(answers);
		connect(yes, &QPushButton::clicked, this, [this]() { (void)replace(); });
		connect(no, &QPushButton::clicked, this, [this]() { m_replace_bar->hide(); });
	}
	m_replace_bar->hide();
	connect(m_lost, QOverload<int>::of(&QComboBox::currentIndexChanged), this,
	        [this](int) { replace_choice_moved(); });
	connect(m_successor, QOverload<int>::of(&QComboBox::currentIndexChanged), this,
	        [this](int) { replace_choice_moved(); });
	col->addWidget(m_replace_bar);
	col->addWidget(m_successions_status);

	/* THE STAGED CHANGES. */
	col = part(m_tabs, QStringLiteral("Staged"));
	m_staged = new QListWidget(this);
	m_confirm_staged = new QPushButton(QStringLiteral("Confirm change"), this);
	m_staged_status = status_label(this);
	col->addWidget(m_staged, 1);
	col->addWidget(note_label(this, QStringLiteral("Each reverts on every host at its deadline "
	                                               "unless confirmed.")));
	col->addWidget(m_confirm_staged);
	col->addWidget(m_staged_status);

	/* THE PROFILE. */
	col = part(m_tabs, QStringLiteral("Profile"));
	m_presets = new fzn_combo_box(this);
	m_choose_preset = new QPushButton(QStringLiteral("Use profile"), this);
	m_preset_status = status_label(this);
	/* THE CHOOSER ABOVE ITS BUTTON, sec 1041, for the same screen. */
	col->addWidget(m_presets);
	row = new QHBoxLayout();
	row->addWidget(m_choose_preset);
	row->addStretch(1);
	col->addLayout(row);
	col->addWidget(m_preset_status);

	m_refresh = new QPushButton(QStringLiteral("Refresh"), this);
	outer->addWidget(m_refresh, 0, Qt::AlignLeft);

	/* EVERY INPUT NAMED for a screen reader, sec 1044: a placeholder and a
	 * spin box's prefix are not read as a name, and the page that decides who
	 * governs an estate met a screen reader with two unnamed boxes. */
	m_key->setAccessibleName(QStringLiteral("Key"));
	m_k->setAccessibleName(QStringLiteral("k, root signatures a revocation needs"));
	m_roots->setAccessibleName(QStringLiteral("Roots"));
	m_votes->setAccessibleName(QStringLiteral("Votes against a key"));
	m_setting_votes->setAccessibleName(QStringLiteral("Votes for a setting's value"));
	m_successions->setAccessibleName(QStringLiteral("Re-keys"));
	m_staged->setAccessibleName(QStringLiteral("Staged changes"));
	m_presets->setAccessibleName(QStringLiteral("Profile"));
	/* EVERY ROW WHOLE AT A PHONE'S WIDTH: a row that neither wraps nor
	 * elides lost its end -- "(this host acts as" at 320 dp (fuzzypickles,
	 * inbox 20261207T1431Z) -- so each wraps at its spaces, and no list
	 * scrolls sideways for a row that would not. */
	for (QListWidget *l : { m_roots, m_votes, m_setting_votes, m_successions, m_staged }) {
		l->setWordWrap(true);
		l->setResizeMode(QListView::Adjust);
		l->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
	}

	fzn_watch_typed(m_key, { m_roots, m_votes, m_successions }, Qt::UserRole);
	connect(m_add_root, &QPushButton::clicked, this, [this]() { add_root(); });
	connect(m_remove_root, &QPushButton::clicked, this, [this]() { remove_root(); });
	connect(m_set_k, &QPushButton::clicked, this, [this]() { set_k(m_k->value()); });
	connect(m_vote, &QPushButton::clicked, this, [this]() { ask_vote(); });
	connect(m_withdraw, &QPushButton::clicked, this, [this]() { ask_withdraw(); });
	connect(m_vote_setting, &QPushButton::clicked, this, [this]() { vote_setting(); });
	connect(m_confirm_succession, &QPushButton::clicked, this,
	        [this]() { confirm_succession(); });
	connect(m_replace, &QPushButton::clicked, this, [this]() { ask_replace(); });
	connect(m_confirm_staged, &QPushButton::clicked, this, [this]() { confirm_staged(); });
	connect(m_choose_preset, &QPushButton::clicked, this,
	        [this]() { choose_preset(m_presets->currentText()); });
	connect(m_refresh, &QPushButton::clicked, this, [this]() { refresh(); });
	refresh();
	fzn_tab_as_read(this);
}

fzn_governance_view::~fzn_governance_view() { delete m_rpc; }

/* A CALL THAT FAILED, said in `status`: the node's words, or that it did not
 * answer. Whether it answered. */
bool fzn_governance_view::said_failed(QLabel *status) const
{
	const QString why = QString::fromUtf8(fzn_gui_rpc_silent(m_rpc));

	status->setText(why.isEmpty() ? QStringLiteral("The node refused.") : why);
	return m_rpc->c.answered != 0;
}

bool fzn_governance_view::fill_roots()
{
	auto *got = new fzn_rpc_roots_t;
	size_t i;

	qtkit_keep_place kept(m_roots, 0, Qt::UserRole);

	m_roots->clear();
	if (fzn_rpc_roots(&m_rpc->c, got) != FZN_RPC_OK) {
		delete got;
		return said_failed(m_roots_status);
	}
	/* THE SPARES, which no device keeps: said so rather than as a key nobody
	 * knows. A node that lists none leaves each said by its key. */
	m_spares.clear();
	{
		fzn_rpc_spare_t spares[8];
		size_t count = 0;

		if (fzn_rpc_spare_list(&m_rpc->c, spares, sizeof spares / sizeof spares[0], &count) == FZN_RPC_OK)
			for (size_t s = 0; s < count && s < sizeof spares / sizeof spares[0]; s++)
				m_spares << QString::fromLatin1(spares[s].key).toLower();
	}
	for (i = 0; i < got->count; i++) {
		const QString key = QString::fromLatin1(got->root[i].key);

		add_row(m_roots, root_words(key, got->root[i].acting != 0, got->root[i].fallback != 0), key);
	}
	titled(m_tabs, 0, "Roots", m_roots->count());
	m_k_held = (int)got->k;
	m_k->setValue((int)got->k);
	m_roots_status->setText(QStringLiteral("%1; %2 to revoke a device.")
	                                .arg(m_roots->count() == 1 ? QStringLiteral("1 root")
	                                                           : QStringLiteral("%1 roots").arg(m_roots->count()))
	                                .arg(got->k == 1 ? QStringLiteral("1 vote") : QStringLiteral("%1 votes").arg(got->k)));
	delete got;
	return true;
}

bool fzn_governance_view::fill_votes()
{
	auto *got = new fzn_rpc_votes_t;
	QStringList items;
	QStringList against;
	int k;
	size_t i;

	qtkit_keep_place kept(m_votes, 0, Qt::UserRole);

	m_votes->clear();
	if (fzn_rpc_votes(&m_rpc->c, got) != FZN_RPC_OK) {
		delete got;
		return said_failed(m_votes_status);
	}
	/* AS THE VIEW READ THE WORDS: `KEY,ISSUER,STATE` each. */
	k = (int)got->k;
	for (i = 0; i < got->count; i++)
		items << QStringLiteral("%1,%2,%3")
		                 .arg(QString::fromLatin1(got->vote[i].against), QString::fromLatin1(got->vote[i].voter),
		                      got->vote[i].withdrawn ? QStringLiteral("withdrawn") : QStringLiteral("standing"));
	delete got;
	/* ONE ROW PER KEY VOTED AGAINST, saying how near k it is: the standing
	 * votes counted, a withdrawn one named but not counted. */
	for (const QString &item : items) {
		QString key = item.section(QLatin1Char(','), 0, 0);

		if (!against.contains(key))
			against << key;
	}
	for (const QString &key : against) {
		int standing = 0, withdrawn = 0;

		for (const QString &item : items)
			if (item.section(QLatin1Char(','), 0, 0) == key) {
				if (item.section(QLatin1Char(','), 2, 2) == QLatin1String("withdrawn"))
					withdrawn++;
				else
					standing++;
			}
		add_row(m_votes,
		        QStringLiteral("%1  %2 of %3%4")
		                .arg(host_words(key))
		                .arg(standing)
		                .arg(k)
		                .arg(withdrawn ? QStringLiteral(", %1 withdrawn").arg(withdrawn)
		                               : QString()),
		        key);
	}
	titled(m_tabs, 1, "Votes", m_votes->count());
	m_votes_status->setText(m_votes->count() ? QStringLiteral("%1 voted against.")
	                                                   .arg(fzn_count_words(m_votes->count(), "key", "keys"))
	                                         : QStringLiteral("No votes held."));
	return true;
}

/* THE VOTES ON A HOST'S SETTING, sec 909: records `vote/HOST/KEY` = VALUE, read
 * from `list record under vote/ FROM` (`ok FROM SHOWN MORE HOST,KEY,VERSION,VALUE
 * ...`), paged. A voter's newest record for a cell is its vote; the rows are
 * each value voted for, with how many voters stand for it. */
bool fzn_governance_view::fill_setting_votes()
{
	struct vote {
		QString voter, cell, value;
		qulonglong version;
	};
	QList<vote> newest;
	QStringList order;
	int i;

	qtkit_keep_place kept(m_setting_votes, 0, Qt::UserRole);

	m_setting_votes->clear();
	{
		auto *got = new fzn_rpc_setting_votes_t;

		if (fzn_rpc_setting_votes(&m_rpc->c, got) != FZN_RPC_OK) {
			const bool answered = m_rpc->c.answered != 0;

			delete got;
			return answered;
		}
		for (size_t g = 0; g < got->count; g++) {
			vote v;

			v.voter = QString::fromUtf8(got->vote[g].voter);
			v.cell = QString::fromUtf8(got->vote[g].cell);
			v.version = (qulonglong)got->vote[g].version;
			v.value = QString::fromUtf8(got->vote[g].value);
			for (i = 0; i < newest.size(); i++)
				if (newest[i].voter == v.voter && newest[i].cell == v.cell)
					break;
			if (i == newest.size())
				newest << v;
			else if (v.version >= newest[i].version)
				newest[i] = v;
		}
		delete got;
	}
	for (const vote &v : newest) {
		QString key = v.cell + QLatin1Char(' ') + v.value;

		if (!order.contains(key))
			order << key;
	}
	for (const QString &key : order) {
		QString cell = key.section(QLatin1Char(' '), 0, 0), value = key.section(QLatin1Char(' '), 1);
		/* `vote/HOST/KEY`: the host by its 16 hex, then the setting's key. */
		QString host = cell.section(QLatin1Char('/'), 1, 1);
		QString setting = cell.section(QLatin1Char('/'), 2);
		int voters = 0;

		for (const vote &v : newest)
			voters += v.cell == cell && v.value == value;
		add_row(m_setting_votes,
		        QStringLiteral("%1 = %2  on %3  %4 of %5")
		                .arg(setting, value, host_words(host))
		                .arg(voters)
		                .arg(m_k_held),
		        host + QLatin1Char(' ') + setting + QLatin1Char(' ') + value);
	}
	titled(m_tabs, 1, "Votes", m_votes->count() + m_setting_votes->count());
	return true;
}

bool fzn_governance_view::fill_successions()
{
	auto *got = new fzn_rpc_successions_t;
	size_t i;

	qtkit_keep_place kept(m_successions, 0, Qt::UserRole);

	m_successions->clear();
	if (fzn_rpc_successions(&m_rpc->c, got) != FZN_RPC_OK) {
		delete got;
		return said_failed(m_successions_status);
	}
	for (i = 0; i < got->count; i++) {
		const QString old_key = QString::fromLatin1(got->rekey[i].old_key);

		add_row(m_successions,
		        QStringLiteral("%1 -> %2  %3")
		                .arg(host_words(old_key), host_words(QString::fromLatin1(got->rekey[i].new_key)),
		                     /* ITS STATE IN WORDS, sec 1723: the node's
		                      * `counting` and `waiting`. */
		                     !strcmp(got->rekey[i].state, "counting") ? QStringLiteral("in effect")
		                     : !strcmp(got->rekey[i].state, "waiting")
		                             ? QStringLiteral("waiting for confirmations")
		                             : QString::fromLatin1(got->rekey[i].state)),
		        old_key);
	}
	delete got;
	titled(m_tabs, 2, "Re-keys", m_successions->count());
	m_successions_status->setText(m_successions->count()
	                                      ? fzn_count_words(m_successions->count(), "re-key", "re-keys") + QLatin1Char('.')
	                                      : QStringLiteral("No devices re-keyed."));
	return true;
}

bool fzn_governance_view::fill_staged()
{
	auto *got = new fzn_rpc_staged_t;
	size_t i;

	qtkit_keep_place kept(m_staged, 0, Qt::UserRole);

	m_staged->clear();
	if (fzn_rpc_staged(&m_rpc->c, got) != FZN_RPC_OK) {
		delete got;
		return said_failed(m_staged_status);
	}
	for (i = 0; i < got->count; i++)
		add_row(m_staged,
		        QStringLiteral("%1  reverts at %2")
		                .arg(QString::fromUtf8(got->change[i].key), QString::fromUtf8(got->change[i].deadline)),
		        QString::fromUtf8(got->change[i].token));
	delete got;
	titled(m_tabs, 3, "Staged", m_staged->count());
	m_staged_status->setText(m_staged->count() ? QStringLiteral("%1 waiting.")
	                                                     .arg(fzn_count_words(m_staged->count(), "change", "changes"))
	                                           : QStringLiteral("No changes waiting."));
	return true;
}

bool fzn_governance_view::fill_preset()
{
	fzn_rpc_presets_t got;
	QString current;
	QStringList items;

	if (fzn_rpc_presets(&m_rpc->c, &got) != FZN_RPC_OK) {
		if (m_rpc->c.answered)
			m_presets->clear();
		return said_failed(m_preset_status);
	}
	current = QString::fromUtf8(got.current);
	QList<qtkit_combo_item> rows;
	for (size_t i = 0; i < got.count; i++) {
		items << QString::fromUtf8(got.choice[i]);
		rows.append({ items.last(), QVariant() });
	}
	/* ONE PICKED AND NOT USED YET stays picked, sec 2202: each look put the
	 * one in force back, and Use profile was then for that. */
	const QString picked = m_presets->currentText();
	const bool waits = picked != m_preset_was && picked != current && items.contains(picked);

	(void)qtkit_fill_combo(m_presets, rows, qMax(0, (int)items.indexOf(waits ? picked : current)));
	if (!waits)
		m_preset_was = m_presets->currentText();
	m_choose_preset->setEnabled(!items.isEmpty());
	m_preset_status->setText(
	        items.isEmpty()
	                ? QStringLiteral("In force: %1. This build offers no other.").arg(current)
	                : QStringLiteral("In force: %1.").arg(current));
	return true;
}

bool fzn_governance_view::refresh()
{
	/* THE HOSTS FIRST, an aid: the devices to choose a replaced one from,
	 * and their names, which the votes and re-keys say them by (sec 1723).
	 * A node that does not list them leaves the choice empty and the keys
	 * said as keys; the rest stands. */
	(void)fill_hosts();
	bool a = fill_roots(), b = fill_votes() && fill_setting_votes(), c = fill_successions(),
	     d = fill_staged(), e = fill_preset();

	replace_asked_gone();
	return a && b && c && d && e;
}

QString fzn_governance_view::host_words(const QString &key) const
{
	const QString lower = key.toLower();

	if (m_names.contains(lower))
		return m_names.value(lower);
	if (lower.size() >= 16 && lower.size() < 64)
		for (auto it = m_names.constBegin(); it != m_names.constEnd(); ++it)
			if (it.key().startsWith(lower))
				return it.value();
	return short_key(key);
}

/* A ROOT BY WHAT IT IS, sec 1980: a device by its name, as the votes and re-keys
 * say it; the spare as the paper it is; this device's own key as this device's;
 * a machine's own key as one. Its key's first hex only where nothing else is known. */
QString fzn_governance_view::root_words(const QString &key, bool acting, bool fallback) const
{
	const QString lower = key.toLower();
	QString words = host_words(key);
	const bool named = words != short_key(key);

	if (m_spares.contains(lower))
		words = QStringLiteral("the spare on paper (%1)").arg(short_key(key));
	else if (acting && !named)
		words = QStringLiteral("this device (%1)").arg(short_key(key));
	else if (fallback && !named)
		words = QStringLiteral("a machine's own key (%1)").arg(short_key(key));
	else if (fallback)
		words += QStringLiteral(", its machine's own key");
	return acting ? words + QStringLiteral("  (this host acts as it)") : words;
}

void fzn_governance_view::set_key(const QString &key)
{
	m_key->setText(key);
}

void fzn_governance_view::select(QListWidget *list, int row)
{
	list->setCurrentRow(row);
}

/* The key typed, or the selected row's: the later of the two. */
QString fzn_governance_view::key_for(QListWidget *list) const
{
	return fzn_typed_or_chosen(m_key, list, Qt::UserRole);
}

/* AN ACT'S ANSWER: on ok `done` said and every part read again; else the
 * node's words, or that it did not answer. */
bool fzn_governance_view::acted(int rc, QLabel *status, const QString &done)
{
	if (rc != FZN_RPC_OK) {
		(void)said_failed(status);
		return false;
	}
	m_key->clear();
	refresh();
	status->setText(done);
	return true;
}

bool fzn_governance_view::add_root()
{
	QString key = m_key->text().trimmed();

	if (key.isEmpty()) {
		m_roots_status->setText(QStringLiteral("Type the new root's key first."));
		return false;
	}
	const QByteArray k = key.toUtf8();
	size_t wants = 0;
	const int rc = fzn_rpc_root_change_wants(&m_rpc->c, 1, k.constData(), (size_t)k.size(), &wants);
	/* SIGNED, AND NOT YET IN CHARGE, sec 2034: it answered ok, and was said to be a root. */
	if (wants && rc == FZN_RPC_OK)
		return acted(rc, m_roots_status,
		             QStringLiteral("Your vote is in, but %1 is not a root until %2 more of your devices in charge put "
		                            "it in too. Each is told as it hears of this; add it there as well.")
		                     .arg(short_key(key))
		                     .arg(wants));
	return acted(rc, m_roots_status, QStringLiteral("%1 is a root.").arg(short_key(key)));
}

bool fzn_governance_view::remove_root()
{
	QString key = key_for(m_roots);

	if (key.isEmpty()) {
		m_roots_status->setText(QStringLiteral("Type or select a root first."));
		return false;
	}
	const QByteArray k = key.toUtf8();
	/* THE OTHERS IN CHARGE, before the act: whom a removal that waits names (sec 2026). */
	QStringList others;
	{
		auto *roots = new fzn_rpc_roots_t;

		if (fzn_rpc_roots(&m_rpc->c, roots) == FZN_RPC_OK)
			for (size_t i = 0; i < roots->count; i++)
				if (!roots->root[i].acting && !roots->root[i].fallback
				    && key.compare(QString::fromLatin1(roots->root[i].key), Qt::CaseInsensitive) != 0)
					others.append(host_words(QString::fromLatin1(roots->root[i].key)));
		delete roots;
	}
	size_t wants = 0;
	const int rc = fzn_rpc_root_remove_wants(&m_rpc->c, k.constData(), (size_t)k.size(), &wants);
	/* SIGNED, AND IN CHARGE STILL: it answered ok, and was said to be a root no more. */
	if (rc == FZN_RPC_OK && wants)
		return acted(rc, m_roots_status,
		             others.isEmpty()
		                     ? QStringLiteral("Your vote is in, but %1 stays a root until %2 more of your devices in "
		                                      "charge take it out too.")
		                               .arg(host_words(key))
		                               .arg(wants)
		                     : QStringLiteral("Your vote is in, but %1 stays a root until %2 more of your devices in "
		                                      "charge take it out too: %3. Each is told as it hears of this; remove "
		                                      "it there as well.")
		                               .arg(host_words(key))
		                               .arg(wants)
		                               .arg(others.join(QStringLiteral(" or "))));
	return acted(rc, m_roots_status, QStringLiteral("%1 is a root no more.").arg(host_words(key)));
}

bool fzn_governance_view::set_k(int k)
{
	return acted(fzn_rpc_quorum_set(&m_rpc->c, k < 0 ? 0u : (unsigned)k), m_roots_status,
	           k == 1 ? QStringLiteral("1 vote now revokes a device.")
	                  : QStringLiteral("%1 votes now revoke a device.").arg(k));
}

/* HOW MANY OTHER HOSTS run on the machine of the one `key` names; 0 where it
 * names none, or the node knows no machines. */
int fzn_governance_view::others_on_machine(const QString &key)
{
	std::vector<fzn_rpc_machine_t> rows(64);
	const QByteArray raw = QByteArray::fromHex(key.toLatin1());
	size_t n = 0, i;
	int others = 0;
	QByteArray machine;
	int rc;

	if (raw.size() != 32)
		return 0;
	/* AS MANY AS THE NODE NAMES: told how many, and asked again with room. */
	while ((rc = fzn_rpc_machines(&m_rpc->c, rows.data(), rows.size(), &n)) == FZN_RPC_ERR_BUFFER_TOO_SMALL)
		rows.resize(n);
	if (rc != FZN_RPC_OK)
		return 0;
	for (i = 0; i < n; i++)
		if (!memcmp(rows[i].host, raw.constData(), 32))
			machine = rows[i].machine;
	for (i = 0; i < n && !machine.isEmpty(); i++)
		others += machine == rows[i].machine && memcmp(rows[i].host, raw.constData(), 32) != 0;
	return others;
}

bool fzn_governance_view::stands_as_root(const QString &key) const
{
	for (int i = 0; i < m_roots->count(); i++)
		if (m_roots->item(i)->data(Qt::UserRole).toString() == key)
			return true;
	return false;
}

void fzn_governance_view::ask_vote()
{
	QString key = key_for(m_votes);

	if (key.isEmpty()) {
		m_votes_status->setText(QStringLiteral("Type or select the key to vote against first."));
		return;
	}
	m_vote_bar->setProperty("key", key);
	m_vote_bar->setProperty("withdraw", false);
	m_vote_yes->setText(QStringLiteral("Vote"));
	/* THE DEVICE, NOT ONE PROGRAM ON IT, sec 1758: a phone lost with three of
	 * this user's programs is three hosts, and one left standing is the thief
	 * let in. */
	const int others = others_on_machine(key);

	/* AND ITS STANDING AS A ROOT, which a vote alone leaves: a stolen laptop
	 * that was one could go on changing who the roots are. */
	const bool root = stands_as_root(key);

	m_vote_bar->setProperty("others", others);
	m_vote_bar->setProperty("root", root);
	if (root && !others)
		m_vote_question->setText(QStringLiteral("Vote to revoke %1, and end its standing as a root? When enough "
		                                        "votes stand, its grant falls on every host. A root's vote "
		                                        "counts at once.")
		                                 .arg(host_words(key)));
	else if (others)
		m_vote_question->setText(QStringLiteral("Vote to revoke %1, and the %2 on the same device? When enough "
		                                        "votes stand, their grants fall on every host. A root's "
		                                        "vote counts at once.")
		                                 .arg(host_words(key), others == 1 ? QStringLiteral("other program")
		                                                                   : QStringLiteral("%1 other programs").arg(others)));
	else
		m_vote_question->setText(QStringLiteral("Vote to revoke %1? When enough votes stand, its grant "
		                                        "falls on every host.")
		                                 .arg(host_words(key)));
	m_vote_bar->show();
}

bool fzn_governance_view::vote()
{
	QString key = m_vote_bar->property("key").toString();

	m_vote_bar->hide();
	if (key.isEmpty())
		return false;
	const QByteArray k = key.toUtf8(), raw = QByteArray::fromHex(k);

	if ((m_vote_bar->property("others").toInt() > 0 || m_vote_bar->property("root").toBool())
	    && raw.size() == 32) {
		size_t voted = 0, refused = 0;
		const int rc = fzn_rpc_machine_revoke(&m_rpc->c, reinterpret_cast<const uint8_t *>(raw.constData()), &voted,
		                                      &refused);

		return acted(rc, m_votes_status,
		             refused ? QStringLiteral("This host voted against %1 of the programs on that device; %2 could "
		                                      "not be voted against, so vote again.")
		                               .arg(voted)
		                               .arg(refused)
		             : voted > 1
		                     ? QStringLiteral("This host voted against %1 and every other program on that device.")
		                               .arg(host_words(key))
		                     : QStringLiteral("This host voted against %1.").arg(host_words(key)));
	}
	return acted(fzn_rpc_vote_against(&m_rpc->c, k.constData(), (size_t)k.size()), m_votes_status,
	           QStringLiteral("This host voted against %1.").arg(host_words(key)));
}

void fzn_governance_view::ask_withdraw()
{
	QString key = key_for(m_votes);

	if (key.isEmpty()) {
		m_votes_status->setText(QStringLiteral("Type or select the key to withdraw this host's vote from first."));
		return;
	}
	m_vote_bar->setProperty("key", key);
	m_vote_bar->setProperty("withdraw", true);
	m_vote_yes->setText(QStringLiteral("Withdraw"));
	m_vote_question->setText(QStringLiteral("Withdraw this host's vote against %1? Where the votes fall below "
	                                        "k, its grant is honoured again.")
	                                 .arg(host_words(key)));
	m_vote_bar->show();
}

bool fzn_governance_view::withdraw()
{
	const QString key = m_vote_bar->property("key").toString();
	const QByteArray raw = QByteArray::fromHex(key.toLatin1());

	m_vote_bar->hide();
	m_vote_bar->setProperty("withdraw", false);
	if (raw.size() != 32) {
		m_votes_status->setText(QStringLiteral("That is not a host's key."));
		return false;
	}
	return acted(fzn_rpc_host_unrevoke(&m_rpc->c, (const uint8_t *)raw.constData()), m_votes_status,
	             QStringLiteral("This host's vote against %1 is withdrawn.").arg(host_words(key)));
}

void fzn_governance_view::cancel_vote()
{
	m_vote_bar->setProperty("key", QString());
	m_vote_bar->hide();
}

bool fzn_governance_view::vote_setting()
{
	QString line = m_setting_votes->currentItem()
	                       ? m_setting_votes->currentItem()->data(Qt::UserRole).toString()
	                       : QString();

	if (line.isEmpty()) {
		m_votes_status->setText(QStringLiteral("Select a value voted for first."));
		return false;
	}
	const QByteArray l = line.toUtf8();
	return acted(fzn_rpc_vote_setting(&m_rpc->c, l.constData(), (size_t)l.size()), m_votes_status,
	           QStringLiteral("This host voted for it too."));
}

bool fzn_governance_view::confirm_succession()
{
	QString key = key_for(m_successions);

	if (key.isEmpty()) {
		m_successions_status->setText(QStringLiteral("Select a re-key first."));
		return false;
	}
	const QByteArray k = key.toUtf8();
	return acted(fzn_rpc_succession_confirm(&m_rpc->c, k.constData(), (size_t)k.size()), m_successions_status,
	           QStringLiteral("This host confirmed %1's re-key.").arg(host_words(key)));
}

/* THIS USER'S HOSTS, this one first, for a device replaced (sec 1716):
 * each by its name, its key as the item's data. */
bool fzn_governance_view::fill_hosts()
{
	auto *hosts = new fzn_gui_siblings;
	fzn_rpc_status_resp_t self;
	QList<qtkit_combo_item> devices, successors;
	bool ok = true;

	m_hosts_filling = true;
	m_names.clear();
	memset(&self, 0, sizeof self);
	if (fzn_rpc_status(&m_rpc->c, &self) == FZN_RPC_OK) {
		const QString key = QString::fromLatin1(QByteArray((const char *)self.host_pubkey, 32).toHex());
		const QString name = self.host_name_len ? QString::fromUtf8(self.host_name, (int)self.host_name_len)
		                                        : short_key(key);

		successors.append({ QStringLiteral("%1 (this device)").arg(name), key });
		m_names.insert(key, QStringLiteral("%1 (this device)").arg(name));
	} else {
		ok = false;
	}
	if (fzn_gui_sibling_list(&m_rpc->c, hosts) == FZN_RPC_OK) {
		for (size_t i = 0; i < hosts->count; i++) {
			const fzn_rpc_sibling_entry_t *h = &hosts->entries[i];
			const QString key = QString::fromLatin1(QByteArray((const char *)h->host_pubkey, 32).toHex());
			const QString name = QString::fromUtf8(h->name, (int)h->name_len);

			devices.append({ name, key });
			successors.append({ name, key });
			if (!name.isEmpty())
				m_names.insert(key, name);
		}
	} else {
		ok = false;
	}
	delete hosts;
	/* ONE GONE LEAVES NONE CHOSEN, sec 2199, not the first of the others: a
	 * device replaced is voted against. A look not answered takes none away. */
	if (ok || m_rpc->c.answered) {
		fzn_fill_choice(m_lost, devices);
		fzn_fill_choice(m_successor, successors);
	}
	m_hosts_filling = false;
	m_replace->setEnabled(m_lost->count() > 0);
	return ok;
}

/* A DEVICE ASKED ABOUT AND GONE, sec 2025: the question is taken back
 * and said, rather than left to be answered about another. After the
 * re-keys, whose count would say over it. */
void fzn_governance_view::replace_asked_gone()
{
	if (!replace_asked() || (m_lost->findData(m_asked_lost) >= 0 && m_successor->findData(m_asked_now) >= 0))
		return;
	m_replace_bar->hide();
	m_successions_status->setText(QStringLiteral("%1 is no longer among your devices; nothing was replaced.")
	                                      .arg(m_lost->findData(m_asked_lost) < 0 ? m_asked_lost_name
	                                                                               : m_asked_now_name));
}

/* A CHOOSER MOVED WHILE THE QUESTION STANDS, sec 2025: by the person, or
 * by anything but a refresh putting the same device back, the question no
 * longer says what Replace would do, so it is taken back. */
void fzn_governance_view::replace_choice_moved()
{
	if (m_hosts_filling || !replace_asked())
		return;
	if (m_lost->currentData().toString() == m_asked_lost && m_successor->currentData().toString() == m_asked_now)
		return;
	m_replace_bar->hide();
	m_successions_status->setText(
	        QStringLiteral("The choice changed after the question; nothing was replaced. Press Replace... to be "
	                       "asked about it."));
}

QStringList fzn_governance_view::replace_choices() const
{
	QStringList out;

	for (int i = 0; i < m_successor->count(); i++)
		out << m_successor->itemText(i);
	return out;
}

/* BY PLACE IN `replace_choices()`: this device, first, is never the lost one. */
void fzn_governance_view::choose_replaced(int lost, int successor)
{
	m_lost->setCurrentIndex(lost - 1);
	m_successor->setCurrentIndex(successor);
}

bool fzn_governance_view::replace_asked() const { return !m_replace_bar->isHidden(); }

void fzn_governance_view::ask_replace()
{
	const QString lost = m_lost->currentData().toString(), now = m_successor->currentData().toString();

	if (lost.size() != 64 || now.size() != 64) {
		m_successions_status->setText(QStringLiteral("Choose the device lost and the host in its place first."));
		return;
	}
	if (lost == now) {
		m_successions_status->setText(QStringLiteral("A device does not take its own place."));
		return;
	}
	/* WHAT IT DOES, ALL OF IT, sec 1980: the vote alone left a device in charge
	 * in, and the question read as the end of the matter. */
	m_replace_question->setText(QStringLiteral("Replace %1 by %2? %1 is taken out for all your devices, in "
	                                           "charge or not, and from now on what named %1 names %2. It is not "
	                                           "undone here.")
	                                    .arg(m_lost->currentText(), m_successor->currentText()));
	m_asked_lost = lost;
	m_asked_now = now;
	m_asked_lost_name = m_lost->currentText();
	m_asked_now_name = m_successor->currentText();
	m_replace_bar->show();
}

bool fzn_governance_view::replace()
{
	/* THE DEVICES THE QUESTION NAMED, sec 2025: a chooser moved since,
	 * or a device gone in a refresh, has taken the question back. */
	const QString lost = m_asked_lost, now = m_asked_now;
	const QString lost_name = m_asked_lost_name, now_name = m_asked_now_name;

	if (!replace_asked())
		return false;
	m_replace_bar->hide();
	if (lost.size() != 64 || now.size() != 64 || lost == now)
		return false;
	return acted(fzn_rpc_succession_name(&m_rpc->c, lost.toLatin1().constData(), now.toLatin1().constData()),
	             m_successions_status,
	             QStringLiteral("%1 is replaced by %2, and taken out for all your devices.").arg(lost_name, now_name));
}

bool fzn_governance_view::confirm_staged()
{
	QString token = m_staged->currentItem() ? m_staged->currentItem()->data(Qt::UserRole).toString()
	                                        : QString();

	if (token.isEmpty()) {
		m_staged_status->setText(QStringLiteral("Select a change first."));
		return false;
	}
	const QByteArray t = token.toUtf8();
	return acted(fzn_rpc_staged_confirm(&m_rpc->c, t.constData(), (size_t)t.size()), m_staged_status,
	           QStringLiteral("Confirmed; it will not revert."));
}

bool fzn_governance_view::choose_preset(const QString &name)
{
	if (name.isEmpty()) {
		m_preset_status->setText(QStringLiteral("Choose a profile first."));
		return false;
	}
	const QByteArray n = name.toUtf8();
	return acted(fzn_rpc_preset_choose(&m_rpc->c, n.constData(), (size_t)n.size()), m_preset_status,
	           QStringLiteral("Profile %1 chosen.").arg(name));
}

QStringList fzn_governance_view::rows(QListWidget *list) const
{
	QStringList out;
	int i;

	for (i = 0; i < list->count(); i++)
		out << list->item(i)->text();
	return out;
}

QStringList fzn_governance_view::tab_titles() const
{
	QStringList out;
	int i;

	for (i = 0; i < m_tabs->count(); i++)
		out << m_tabs->tabText(i);
	return out;
}

QString fzn_governance_view::preset() const
{
	return m_presets->currentText();
}

QStringList fzn_governance_view::preset_choices() const
{
	QStringList out;
	int i;

	for (i = 0; i < m_presets->count(); i++)
		out << m_presets->itemText(i);
	return out;
}

bool fzn_governance_view::vote_asked() const
{
	return !m_vote_bar->isHidden();
}

QString fzn_governance_view::roots_status() const { return m_roots_status->text(); }
QString fzn_governance_view::votes_status() const { return m_votes_status->text(); }
QString fzn_governance_view::successions_status() const { return m_successions_status->text(); }
QString fzn_governance_view::staged_status() const { return m_staged_status->text(); }
QString fzn_governance_view::preset_status() const { return m_preset_status->text(); }
