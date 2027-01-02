/* See rules_view.h. */
#include "rules_view.h"
#include "answer_near.h"
#include <qtkit/qtkit_secret.h>
#include <qtkit/qtkit_sheet.h>
#include "combo.h"
#include "keep_place.h"
#include <qtkit/qtkit_list.h>
#include "phone_layout.h"
#include "plain_label.h"
#include "rpc_ask.h"
#include "tab_as_read.h"

#include <QDateTime>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QSignalBlocker>
#include <QVBoxLayout>

#include <vector>

#define ROLE_ID (Qt::UserRole)
#define MACHINES_MAX 4096

fzn_rules_view::fzn_rules_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc)
{
	fzn_phone_layout_watch(this);
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	auto *title = fzn_plain_label(tr("People on all your machines"), this);
	QFont bold = title->font();
	bold.setBold(true);
	title->setFont(bold);
	m_none = fzn_plain_label(tr("Nobody is let in everywhere. Say it once here and it holds on each machine of yours, the ones "
	                            "you get later too."), this);
	m_none->setWordWrap(true);
	/* WHERE THE RULES START FROM, sec 1888: to try either end. */
	m_from = new fzn_combo_box(this);
	m_from->setAccessibleName(tr("Where the rules start from"));
	/* NOT AS WIDE AS ITS LONGEST ENTRY, which was two pixels past a cover screen's 320. */
	m_from->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
	m_from->setMinimumContentsLength(16);
	m_from->addItem(tr("As this host starts any estate (everything is allowed but what is taken away here)"), FZN_RPC_RULE_FROM_BUILT);
	m_from->addItem(tr("Each machine says who may come in"), FZN_RPC_RULE_FROM_NONE);
	m_from->addItem(tr("Nothing is allowed but what is let here"), FZN_RPC_RULE_FROM_DENY);
	m_from->addItem(tr("Everything is allowed but what is taken away here"), FZN_RPC_RULE_FROM_ALLOW);
	m_rules = new QListWidget(this);
	m_rules->setAccessibleName(tr("Who may do what on your machines"));
	m_rules->setWordWrap(true);
	m_rules->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
	m_rules->setSizeAdjustPolicy(QAbstractScrollArea::AdjustToContents);
	m_rules->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Maximum);
	m_end = new QPushButton(tr("End this"), this);
	m_end->setEnabled(false);
	m_who = new QLineEdit(this);
	m_who->setInputMethodHints(Qt::ImhNoAutoUppercase | Qt::ImhNoPredictiveText);
	m_who->setPlaceholderText(tr("a contact, their card, or a name to log in by"));
	m_who->setAccessibleName(tr("Who to let in on your machines"));
	m_level = new fzn_combo_box(this);
	m_level->setAccessibleName(tr("What they may do"));
	/* THE LAST THREE ARE EXCEPTIONS, sec 1935: what they give stands over what is taken away. */
	m_level->addItems({ tr("may look at"), tr("may use"), tr("may manage"), tr("may not touch"), tr("may still look at"),
	                    tr("may still use"), tr("may still manage") });
	m_what = new fzn_combo_box(this);
	m_what->setAccessibleName(tr("Of what"));
	m_what->addItem(tr("everything"));
	m_where = new fzn_combo_box(this);
	m_where->setAccessibleName(tr("On which machine"));
	m_where->setPlaceholderText(tr("Choose a machine"));
	m_where->addItem(tr("on every machine"));
	m_until = new fzn_combo_box(this);
	m_until->setAccessibleName(tr("For how long"));
	m_until->addItem(tr("for good"), 0);
	m_until->addItem(tr("for a day"), 86400);
	m_until->addItem(tr("for a week"), 7 * 86400);
	m_until->addItem(tr("for a month"), 30 * 86400);
	m_let = new QPushButton(tr("Let in"), this);
	m_group = new QLineEdit(this);
	m_group->setPlaceholderText(tr("or a group to put them in"));
	m_group->setAccessibleName(tr("The group to put them in"));
	m_group->setInputMethodHints(Qt::ImhNoAutoUppercase | Qt::ImhNoPredictiveText);
	m_put = new QPushButton(tr("Put in group"), this);
	m_given = fzn_plain_label(this);
	m_given->setWordWrap(true);
	m_given->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
	m_given->hide();
	m_copy = new QPushButton(tr("Copy it for them"), this);
	/* NOT SPOKEN AS the one of the machine in hand is, in the same window. */
	m_copy->setAccessibleName(tr("Copy the name and the password for them, for all your machines"));
	m_copy->hide();
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);

	auto *one = new QHBoxLayout, *two = new QHBoxLayout;
	one->addWidget(m_level);
	one->addWidget(m_what, 1);
	two->addWidget(m_where, 1);
	two->addWidget(m_until);
	auto *col = new QVBoxLayout(this);
	col->setContentsMargins(0, 0, 0, 0); /* qtty-allow: none at all, in pixels or cells */
	col->addWidget(title);
	col->addWidget(m_from);
	col->addWidget(m_none);
	col->addWidget(m_rules);
	col->addWidget(m_end, 0, Qt::AlignLeft);
	col->addWidget(m_who);
	col->addLayout(one);
	col->addLayout(two);
	col->addWidget(m_let, 0, Qt::AlignLeft);
	auto *three = new QHBoxLayout;
	three->addWidget(m_group, 1);
	three->addWidget(m_put);
	col->addLayout(three);
	col->addWidget(m_given);
	col->addWidget(m_copy, 0, Qt::AlignLeft);
	col->addWidget(m_status);

	connect(m_rules, &QListWidget::currentRowChanged, [this](int row) { m_end->setEnabled(row >= 0); });
	qtkit_choose_by_screen_reader(m_rules, nullptr);
	connect(m_end, &QPushButton::clicked, [this]() { end(m_rules->currentRow()); });
	const auto let = [this]() {
		const int level = m_level->currentIndex() == 3 ? FZN_RPC_RULE_NOTHING : m_level->currentIndex() + 1;

		if (let_in(m_who->text(), level, place_chosen(), m_until->currentData().toLongLong()))
			m_who->clear();
	};
	connect(m_let, &QPushButton::clicked, let);
	connect(m_put, &QPushButton::clicked, [this]() {
		if (put_in_group(m_who->text(), m_group->text()))
			m_group->clear();
	});
	connect(m_level, QOverload<int>::of(&QComboBox::currentIndexChanged),
	        [this](int i) { m_let->setText(i == 3 ? tr("Take away") : tr("Let in")); });
	connect(m_from, QOverload<int>::of(&QComboBox::activated), [this](int i) { (void)start_from(m_from->itemData(i).toInt()); });
	connect(m_who, &QLineEdit::returnPressed, let);
	/* COPIED AS A SECRET, sec 2045, as the visitors view copies it. */
	connect(m_copy, &QPushButton::clicked, [this]() {
		qtkit_copy_secret(m_for_them);
		m_status->setText(tr("Copied, the password with it."));
	});
	fzn_answer_near(this, m_status);
	fzn_tab_as_read(this);
}

fzn_rules_view::~fzn_rules_view() { delete m_rpc; }

bool fzn_rules_view::fail()
{
	m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
	return false;
}

void fzn_rules_view::offer(const QStringList &subjects, const QString &label)
{
	m_subjects = subjects;
	m_label = label;
	m_what->clear();
	m_what->addItems({ label, tr("everything") });
}

static void member_kept(void *ctx, const fzn_rpc_visit_member_t *m)
{
	static_cast<std::vector<fzn_rpc_visit_member_t> *>(ctx)->push_back(*m);
}

static void rule_kept(void *ctx, const fzn_rpc_visit_rule_t *r)
{
	static_cast<std::vector<fzn_rpc_visit_rule_t> *>(ctx)->push_back(*r);
}

bool fzn_rules_view::refresh()
{
	std::vector<fzn_rpc_visit_rule_t> rules;
	std::vector<fzn_rpc_visit_member_t> members;
	std::vector<fzn_rpc_machine_t> machines(MACHINES_MAX);
	fzn_gui_siblings siblings;
	fzn_rpc_peer_list_resp_t contacts;
	size_t n = 0;

	if (fzn_rpc_visit_rules(&m_rpc->c, rule_kept, &rules) != FZN_RPC_OK) {
		m_known = false;
		(void)fail();
		return m_rpc->c.answered;
	}
	m_known = true;
	{
		int from = FZN_RPC_RULE_FROM_NONE, chosen = 1;
		const QSignalBlocker quiet(m_from);

		/* A NODE OF BEFORE THE CHOICE has none to show; an estate that never chose follows its host. */
		m_from->setVisible(fzn_rpc_visit_rule_default_chosen(&m_rpc->c, &from, &chosen) == FZN_RPC_OK);
		m_from->setItemText(0, from == FZN_RPC_RULE_FROM_DENY ? tr("As this host starts any estate (nothing is allowed but what is let here)")
		                                                      : tr("As this host starts any estate (everything is allowed but what is taken away here)"));
		m_from->setCurrentIndex(qMax(0, m_from->findData(chosen ? from : FZN_RPC_RULE_FROM_BUILT)));
	}
	{
		/* THIS PERSON, as a rule names them: `get identity`'s second key. */
		const char *rest = nullptr;
		size_t rest_len = 0;

		m_self.clear();
		if (fzn_rpc_node(&m_rpc->c, "get", "identity", 8, &rest, &rest_len) == FZN_RPC_OK && rest_len == 129u)
			m_self = QStringLiteral("fuzznet:") + QString::fromLatin1(rest + 65, 64);
	}
	memset(&contacts, 0, sizeof contacts);
	m_names.clear();
	if (fzn_rpc_peer_list(&m_rpc->c, &contacts) == FZN_RPC_OK)
		for (size_t i = 0; i < contacts.count; i++)
			m_names.insert(QStringLiteral("fuzznet:") + QString::fromLatin1(QByteArray((const char *)contacts.entries[i].root_pubkey, 32).toHex()),
			               QString::fromUtf8(contacts.entries[i].name, (int)contacts.entries[i].name_len));
	fzn_rpc_peer_list_release(&contacts);

	/* A MACHINE BY THE NAME of the first host on it that has one. */
	m_machines.clear();
	const bool read = fzn_rpc_machines(&m_rpc->c, machines.data(), machines.size(), &n) == FZN_RPC_OK
	                  && fzn_gui_sibling_list(&m_rpc->c, &siblings) == FZN_RPC_OK;
	if (read)
		for (size_t i = 0; i < n && i < machines.size(); i++) {
			const QString digits = QString::fromLatin1(machines[i].machine);
			QString name;
			bool ours = true, had = false;

			for (size_t k = 0; k < siblings.count; k++)
				if (!memcmp(siblings.entries[k].host_pubkey, machines[i].host, 32)) {
					ours = false;
					name = QString::fromUtf8(siblings.entries[k].name, (int)siblings.entries[k].name_len);
				}
			if (ours)
				name = tr("this one");
			for (auto &m : m_machines)
				if (m.first == digits) {
					had = true;
					if (ours || m.second.isEmpty())
						m.second = name;
				}
			if (!had)
				m_machines.append({ digits, name });
		}
	{
		/* THE MACHINE CHOSEN GONE, sec 2199: none is, and it is said. It fell
		 * back to every machine, and a rule for one was made for them all. */
		const QSignalBlocker quiet(m_where);
		QList<qtkit_combo_item> items;
		QString gone;

		items.append({ tr("on every machine"), QString() });
		for (const auto &m : std::as_const(m_machines))
			items.append({ tr("on %1").arg(m.second.isEmpty() ? m.first : m.second), m.first });
		/* Not answered, the list stands, and what is chosen is refused by
		 * place_chosen() until it is read. */
		if (read || m_rpc->c.answered)
			fzn_fill_choice(m_where, items, &gone);
		if (!gone.isEmpty())
			m_status->setText(tr("The machine chosen, \"%1\", is not among yours any more. Choose where.").arg(gone));
	}
	{
		const QSignalBlocker quiet(m_rules);
		qtkit_keep_place kept(m_rules, 0, ROLE_ID);

		m_rules->clear();
		for (const fzn_rpc_visit_rule_t &r : rules) {
			const QString p = QString::fromUtf8(r.who), what = QString::fromUtf8(r.what);
			const QString who = p == m_self                             ? tr("You")
			                    : m_names.contains(p)                   ? m_names.value(p)
			                    : p == QLatin1String("machine:all")     ? tr("Every machine")
			                    : p.startsWith(QLatin1String("group:")) ? tr("Everyone in %1").arg(p.mid(6))
			                    : p.startsWith(QLatin1String("machine:")) ? tr("The machine %1").arg(machine_called(p.mid(8)))
			                    : p.startsWith(QLatin1String("login:")) ? p.mid(6)
			                    : p.startsWith(QLatin1String("fuzznet:")) ? tr("somebody by the key %1").arg(p.mid(8, 8))
			                                                              : p;
			const QString of = what.isEmpty() ? tr("everything") : m_subjects.contains(what) ? m_label : what;
			QStringList where;

			for (size_t i = 0; i < r.machine_count; i++)
				where << machine_called(QString::fromLatin1(r.machines[i]));
			QString line = (r.level == FZN_RPC_RULE_NOTHING ? tr("%1 may not touch %2 on %3")
			                : r.still && r.level == FZN_RPC_RULE_LOOK ? tr("%1 may still look at %2 on %3, whatever is taken away")
			                : r.still && r.level == FZN_RPC_RULE_USE  ? tr("%1 may still use %2 on %3, whatever is taken away")
			                : r.still                                 ? tr("%1 may still manage %2 on %3, whatever is taken away")
			                : r.level == FZN_RPC_RULE_LOOK            ? tr("%1 may look at %2 on %3")
			                : r.level == FZN_RPC_RULE_USE             ? tr("%1 may use %2 on %3")
			                                                          : tr("%1 may manage %2 on %3"))
			                       .arg(who, of, where.isEmpty() ? tr("every machine") : where.join(QStringLiteral(", ")));
			if (r.until_s)
				line += (qint64)r.until_s <= QDateTime::currentSecsSinceEpoch()
				                ? tr(" (it has ended)")
				                : tr(", until %1").arg(QDateTime::fromSecsSinceEpoch((qint64)r.until_s).toString(QStringLiteral("yyyy-MM-dd hh:mm")));
			auto *item = new QListWidgetItem(line, m_rules);

			item->setData(ROLE_ID, QString::fromLatin1(r.id));
		}
		/* WHO IS IN EACH GROUP, sec 1892, after the rules: from a node that has groups. */
		if (fzn_rpc_visit_members(&m_rpc->c, member_kept, &members) == FZN_RPC_OK)
			for (const fzn_rpc_visit_member_t &m : members) {
				const QString p = QString::fromUtf8(m.who);
				const QString who = p == m_self                               ? tr("You")
				                    : m_names.contains(p)                     ? m_names.value(p)
				                    : p.startsWith(QLatin1String("machine:")) ? tr("The machine %1").arg(machine_called(p.mid(8)))
				                    : p.startsWith(QLatin1String("login:"))   ? p.mid(6)
				                    : p.startsWith(QLatin1String("fuzznet:")) ? tr("somebody by the key %1").arg(p.mid(8, 8))
				                                                              : p;
				auto *item = new QListWidgetItem(tr("%1 is in the group %2").arg(who, QString::fromUtf8(m.group)), m_rules);

				item->setData(ROLE_ID, QStringLiteral("m:") + QString::fromLatin1(m.id));
			}
	}
	m_rules->updateGeometry();
	m_rules->setVisible(m_rules->count() > 0);
	m_end->setVisible(m_rules->count() > 0);
	m_end->setEnabled(m_rules->currentRow() >= 0);
	m_none->setVisible(!m_rules->count());
	return true;
}

bool fzn_rules_view::put_in_group(const QString &name, const QString &group)
{
	const QString who = name.trimmed(), g = group.trimmed();
	QString principal = m_names.key(who);
	char id[9];

	if (who.isEmpty() || g.isEmpty()) {
		m_status->setText(tr("Say who, and the group to put them in."));
		return false;
	}
	if (principal.isEmpty())
		principal = who.contains(QLatin1Char(':')) ? who : QStringLiteral("login:") + who;
	if (fzn_rpc_visit_member_add(&m_rpc->c, g.toUtf8().constData(), principal.toUtf8().constData(), id) != FZN_RPC_OK)
		return fail();
	(void)refresh();
	m_status->setText(tr("%1 is in the group %2 now, on every machine.").arg(who, g));
	return true;
}

int fzn_rules_view::count() const { return m_rules->count(); }

QString fzn_rules_view::machine_called(const QString &digits) const
{
	for (const auto &m : std::as_const(m_machines))
		if (m.first == digits && !m.second.isEmpty())
			return m.second;
	return digits;
}

/* WHERE A RULE IS TO STAND: 0 every machine, else one in `m_machines`, by what
 * is chosen and not its row, since an open list is not filled again; -1 none. */
int fzn_rules_view::place_chosen() const
{
	const QString digits = m_where->currentData().toString();

	if (m_where->currentIndex() < 0)
		return -1;
	if (digits.isEmpty())
		return 0;
	for (int i = 0; i < m_machines.size(); i++)
		if (m_machines[i].first == digits)
			return i + 1;
	return -1;
}

int fzn_rules_view::from() const { return m_from->currentData().toInt(); }

bool fzn_rules_view::start_from(int from)
{
	char made[9];

	if (fzn_rpc_visit_rule_start(&m_rpc->c, from, made) != FZN_RPC_OK) {
		(void)fail();
		(void)refresh();
		return false;
	}
	(void)refresh();
	m_status->setText(from == FZN_RPC_RULE_FROM_DENY
	                          ? (made[0] ? tr("Nothing is allowed now but what is let here. You may still do everything, by the first "
	                                          "rule.")
	                                     : tr("Nothing is allowed now but what is let here."))
	                  : from == FZN_RPC_RULE_FROM_BUILT ? tr("The rules start again as this host starts any estate.")
	                  : from == FZN_RPC_RULE_FROM_ALLOW ? tr("Everything is allowed now but what is taken away here, to your own "
	                                                         "devices and machines and those let in by name.")
	                                                    : tr("Each machine says again who may come in."));
	return true;
}

bool fzn_rules_view::let_in(const QString &name, int level, int where, qint64 seconds)
{
	QString who = name.trimmed();
	const bool ours = !m_subjects.isEmpty() && m_what->currentIndex() == 0;
	QString principal = m_names.key(who);
	fzn_rpc_visit_rule_t r;
	fzn_rpc_let_t told;
	QString password, failed;
	char id[9];

	m_given->hide();
	m_copy->hide();
	m_given->clear();
	m_for_them.clear();
	if (who.isEmpty()) {
		m_status->setText(tr("Say who: a contact, or a name they log in by."));
		return false;
	}
	/* NEVER WIDER THAN SAID: no machine chosen is not every machine. */
	if (where < 0 || where > m_machines.size()) {
		m_status->setText(tr("Choose on which machine."));
		return false;
	}
	/* BY THEIR CARD, sec 1878: whose machine a new one is. */
	if (who.startsWith(QLatin1String("FZC1:"))) {
		const QByteArray card = who.simplified().remove(QLatin1Char(' ')).toUtf8();
		char by[FZN_RPC_CARD_WHO_MAX + 1], called[FZN_RPC_PEER_NAME_MAX + 1];

		if (fzn_rpc_contact_by_card(&m_rpc->c, card.constData(), (size_t)card.size(), by, called) != FZN_RPC_OK)
			return fail();
		principal = QString::fromLatin1(by);
		who = QString::fromUtf8(called);
	}
	if (principal.isEmpty())
		principal = who.contains(QLatin1Char(':')) ? who : QStringLiteral("login:") + who;
	memset(&r, 0, sizeof r);
	/* PAST MANAGE, an exception: the level and FZN_RULES_VIEW_STILL. */
	r.still = level > FZN_RPC_RULE_MANAGE;
	r.level = r.still ? level - FZN_RULES_VIEW_STILL : level;
	if (principal.toUtf8().size() >= (int)sizeof r.who) {
		m_status->setText(tr("That name is too long."));
		return false;
	}
	snprintf(r.who, sizeof r.who, "%s", principal.toUtf8().constData());
	if (where > 0) {
		snprintf(r.machines[0], sizeof r.machines[0], "%s", m_machines[where - 1].first.toLatin1().constData());
		r.machine_count = 1;
	}
	if (seconds > 0)
		r.until_s = (uint64_t)(QDateTime::currentSecsSinceEpoch() + seconds);
	/* A PROGRAM THAT ANSWERS BY SEVERAL NAMES is let by a rule for each. */
	const QStringList subjects = ours ? m_subjects : QStringList{ QString() };
	for (const QString &s : subjects) {
		snprintf(r.what, sizeof r.what, "%s", s.toUtf8().constData());
		const int rc = fzn_rpc_visit_rule_everywhere(&m_rpc->c, &r, id, &told);

		if (told.password[0])
			password = QString::fromLatin1(told.password);
		memset(told.password, 0, sizeof told.password);
		if (rc != FZN_RPC_OK) {
			(void)fail();
			if (password.isEmpty())
				return false;
			/* A PASSWORD SET IS THEIRS whatever came after, so it is shown; one
			 * not answered for may be set or not, and is said to be (sec 2028). */
			failed = m_status->text();
			if (told.password_state == FZN_RPC_PASSWORD_NONE)
				failed += QLatin1Char(' ') + tr("The password below may be set or not: if it does not let them in, make "
				                                "them another among the logins.");
			break;
		}
	}
	const QString shown = principal.startsWith(QLatin1String("login:")) ? principal.mid(6) : who;

	if (!password.isEmpty()) {
		m_for_them = tr("Name: %1\nPassword: %2").arg(shown, password);
		m_given->setText(m_for_them + QLatin1Char('\n') + tr("The password is shown only now. Each machine's own code says where it is."));
		m_given->show();
		m_copy->show();
	}
	(void)refresh();
	if (!failed.isEmpty())
		m_status->setText(tr("Not let in: %1").arg(failed));
	else if (level == FZN_RPC_RULE_NOTHING)
		m_status->setText(tr("%1 may not touch it now, whatever else says they may.").arg(who));
	else if (principal.startsWith(QLatin1String("group:")))
		m_status->setText(tr("Everyone in %1 may do it now.").arg(principal.mid(6)));
	else if (principal.startsWith(QLatin1String("machine:")))
		m_status->setText(tr("%1 may do it now.").arg(principal == QLatin1String("machine:all") ? tr("Every machine")
		                                                                                     : tr("The machine %1").arg(machine_called(principal.mid(8)))));
	else
		m_status->setText(principal.startsWith(QLatin1String("fuzznet:")) ? tr("%1 may come in as themselves, from any device of theirs.").arg(who)
		                  : password.isEmpty()                            ? tr("%1 is let in, by the password they have.").arg(shown)
		                                                                  : tr("%1 is let in.").arg(shown));
	return failed.isEmpty();
}

bool fzn_rules_view::end(int row)
{
	QListWidgetItem *item = row >= 0 ? m_rules->item(row) : nullptr;

	if (!item)
		return false;
	const QString line = item->text(), id = item->data(ROLE_ID).toString();

	if (id.startsWith(QLatin1String("m:"))) {
		if (fzn_rpc_visit_member_remove(&m_rpc->c, id.mid(2).toLatin1().constData()) != FZN_RPC_OK)
			return fail();
		(void)refresh();
		m_status->setText(tr("Out of the group, on every machine: %1.").arg(line));
		return true;
	}
	if (fzn_rpc_visit_rule_remove(&m_rpc->c, id.toLatin1().constData()) != FZN_RPC_OK)
		return fail();
	(void)refresh();
	m_status->setText(tr("Ended, on every machine: %1. Their login stays.").arg(line));
	return true;
}

QString fzn_rules_view::given() const { return m_for_them; }

QStringList fzn_rules_view::rules() const
{
	QStringList out;

	for (int i = 0; i < m_rules->count(); i++)
		out << m_rules->item(i)->text();
	return out;
}

QStringList fzn_rules_view::places() const
{
	QStringList out;

	for (int i = 0; i < m_where->count(); i++)
		out << m_where->itemText(i);
	return out;
}

QString fzn_rules_view::status() const { return m_status->text(); }
