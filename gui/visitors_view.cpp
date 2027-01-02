/* See visitors_view.h. */
#include "visitors_view.h"
#include "answer_near.h"
#include <qtkit/qtkit_sheet.h>
#include "keep_place.h"
#include "phone_layout.h"
#include "plain_label.h"
#include "qr_view.h"
#include "combo.h"
#include <qtkit/qtkit_list.h>
#include <qtkit/qtkit_secret.h>
#include <qtkit/qtkit_refill.h>
#include <qtkit/qtkit_wrapping_check.h>
#include "rpc_ask.h"
#include "rules_view.h"
#include "tab_as_read.h"

#include <algorithm>

#include <QCheckBox>
#include <QComboBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QSignalBlocker>
#include <QVBoxLayout>

#include <vector>

#define LOGINS_MAX 1024
#define ROLE_PRINCIPAL (Qt::UserRole)
#define ROLE_LEVEL (Qt::UserRole + 1)

/* `login:alice` is shown as alice (logins_view.cpp). */
static QString shown_name(const QString &principal)
{
	return principal.startsWith(QLatin1String("login:")) ? principal.mid(6) : principal;
}

/* AND A CONTACT, in by their own key, by the name this user gives them. */
QString fzn_visitors_view::named(const QString &principal) const
{
	const QString contact = m_names.value(principal);

	if (!contact.isEmpty())
		return contact;
	if (principal.startsWith(QLatin1String("fuzznet:")))
		return tr("somebody by the key %1").arg(principal.mid(8, 8));
	return shown_name(principal);
}

static QString for_how_long(quint64 seconds)
{
	if (seconds < 60)
		return QObject::tr("a moment");
	if (seconds < 3600)
		return QObject::tr("%n minute(s)", nullptr, (int)(seconds / 60));
	return QObject::tr("%n hour(s)", nullptr, (int)(seconds / 3600));
}

static QListWidget *rows_of(QWidget *parent, const QString &name)
{
	auto *list = new QListWidget(parent);

	list->setAccessibleName(name);
	list->setWordWrap(true);
	list->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
	/* AS TALL AS ITS ROWS, so two names do not push the code off a phone. */
	list->setSizeAdjustPolicy(QAbstractScrollArea::AdjustToContents);
	list->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Maximum);
	return list;
}

fzn_visitors_view::fzn_visitors_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc)
{
	fzn_phone_layout_watch(this);
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	/* SHORT, AND THE SENTENCE BELOW IT: a check box's words do not wrap,
	 * and "People with a login may configure this machine" scrolled a
	 * phone's page sideways at font scale 1.5 (fuzzypickles' walk). */
	m_open = new qtkit_wrapping_check(tr("Let visitors in"), this);
	m_open->setAccessibleName(tr("People with a login may configure this machine"));
	auto *intro = fzn_plain_label(tr("Visitors, with a login, may configure this machine: from a machine that is "
	                                 "not one of yours, with a name and a password you gave them. It makes nobody "
	                                 "a device or a contact of yours."),
	                              this);
	intro->setWordWrap(true);
	m_box = new QWidget(this);
	auto *for_label = fzn_plain_label(tr("Logins for"), m_box);
	m_audience = new QLineEdit(QStringLiteral("config"), m_box);
	m_audience->setAccessibleName(tr("Which logins may configure this machine"));
	m_audience->setToolTip(fzn_plain_tip(tr("The word their logins are kept for, as the list of logins has it. A word "
	                                        "of its own keeps the wifi's guests out.")));
	for_label->setBuddy(m_audience);
	m_who_label = fzn_plain_label(m_box);
	m_who_label->setWordWrap(true);
	m_logins = rows_of(m_box, tr("Who may do everything on this machine"));
	m_level = new fzn_combo_box(m_box);
	m_level->setAccessibleName(tr("What the chosen login may do"));
	m_level->hide();
	m_contacts = new fzn_combo_box(m_box);
	m_contacts->setAccessibleName(tr("Let a contact in, with no password"));
	m_contacts->setToolTip(fzn_plain_tip(tr("They log in as themselves, from any device of theirs.")));
	m_new = new QLineEdit(m_box);
	/* A PHONE'S KEYBOARD capitalises otherwise, and another spelling is refused as a
	 * wrong password is (fuzzypickles, 2026-12-16). */
	m_new->setInputMethodHints(Qt::ImhNoAutoUppercase | Qt::ImhNoPredictiveText);
	m_new->setPlaceholderText(tr("alice"));
	m_new->setAccessibleName(tr("Who to let in, a name"));
	m_let = new QPushButton(tr("Let somebody in"), m_box);
	m_let->setToolTip(fzn_plain_tip(tr("Makes a login by that name, with a password nobody guesses, and shows what to give them.")));
	/* WHAT TO GIVE THEM, the password among it and shown this once. */
	m_given = fzn_plain_label(m_box);
	m_given->setWordWrap(true);
	m_given->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
	m_given->hide();
	m_give = new QPushButton(tr("Copy it for them"), m_box);
	m_give->setToolTip(fzn_plain_tip(tr("The password is shown only now. Send it by a way you trust.")));
	m_give->hide();
	auto *code_label = fzn_plain_label(tr("Give them this code, which says where this machine is"), m_box);
	code_label->setWordWrap(true);
	m_code = new QLineEdit(m_box);
	m_code->setReadOnly(true);
	m_code->setAccessibleName(tr("This machine's code"));
	code_label->setBuddy(m_code);
	m_copy = new QPushButton(tr("Copy"), m_box);
	/* A CODE OF NO USE OUTSIDE, sec 1850, said beside it, and what mends that. */
	m_where = fzn_plain_label(m_box);
	m_where->setWordWrap(true);
	m_outside = new QLineEdit(m_box);
	m_outside->setPlaceholderText(tr("my.example.net 6280"));
	m_outside->setAccessibleName(tr("Where people outside find this machine, an address and a port"));
	m_outside->setToolTip(fzn_plain_tip(tr("The address of the router before this machine, and the UDP port it passes on to "
	                                       "it. Left empty, the code says this machine's own address.")));
	m_another = new QPushButton(tr("Make another code..."), m_box);
	m_another->setToolTip(fzn_plain_tip(tr("Where the code has gone to people it was not meant for.")));
	m_qr = new fzn_qr_view(m_box);
	m_qr->setAccessibleName(tr("This machine's code to scan"));
	m_in_label = fzn_plain_label(m_box);
	m_in_label->setWordWrap(true);
	m_in = rows_of(m_box, tr("Who is logged in here"));
	m_out = new QPushButton(tr("Put out"), m_box);
	m_out->setToolTip(fzn_plain_tip(tr("End what they are doing. While their login stands they can come in again.")));
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);

	auto *top = new QHBoxLayout;
	top->addWidget(for_label);
	top->addWidget(m_audience, 1);
	auto *line = new QHBoxLayout;
	line->addWidget(m_code, 1);
	line->addWidget(m_copy);
	auto *box = new QVBoxLayout(m_box);
	box->setContentsMargins(0, 0, 0, 0); /* qtty-allow: none at all, in pixels or cells */
	box->addLayout(top);
	box->addWidget(m_who_label);
	box->addWidget(m_logins);
	box->addWidget(m_level, 0, Qt::AlignLeft);
	auto *add = new QHBoxLayout;
	add->addWidget(m_new, 1);
	add->addWidget(m_let);
	box->addLayout(add);
	box->addWidget(m_given);
	box->addWidget(m_give, 0, Qt::AlignLeft);
	box->addWidget(m_contacts, 0, Qt::AlignLeft);
	box->addWidget(m_in_label);
	box->addWidget(m_in);
	box->addWidget(m_out, 0, Qt::AlignLeft);
	box->addWidget(code_label);
	box->addLayout(line);
	box->addWidget(m_where);
	box->addWidget(m_outside);
	box->addWidget(m_another, 0, Qt::AlignLeft);
	box->addWidget(m_qr);
	auto *col = new QVBoxLayout(this);
	col->addWidget(m_open);
	col->addWidget(intro);
	col->addWidget(m_status);
	m_rules_in = fzn_plain_label(this);
	m_rules_in->setWordWrap(true);
	m_rules_in->hide();
	col->addWidget(m_rules_in);
	col->addWidget(m_box);
	m_rules = new fzn_rules_view(ask, ask_ctx, this);
	col->addWidget(m_rules);
	col->addStretch(1);
	m_box->hide();

	connect(m_open, &QCheckBox::clicked, [this](bool on) { on ? open(m_audience->text()) : shut(); });
	connect(m_audience, &QLineEdit::editingFinished, [this]() {
		if (is_open() && m_audience->isModified())
			open(m_audience->text());
	});
	connect(m_logins, &QListWidget::itemChanged, [this](QListWidgetItem *item) {
		allow_all(m_logins->row(item), item->checkState() == Qt::Checked);
	});
	connect(m_logins, &QListWidget::currentRowChanged, [this](int row) {
		QListWidgetItem *item = row >= 0 ? m_logins->item(row) : nullptr;
		const QSignalBlocker quiet(m_level);

		m_level->setEnabled(item != nullptr);
		if (item)
			m_level->setCurrentIndex(item->data(ROLE_LEVEL).toInt());
	});
	qtkit_choose_by_screen_reader(m_logins, nullptr);
	connect(m_level, qOverload<int>(&QComboBox::activated), [this](int i) { allow(m_logins->currentRow(), i); });
	connect(m_contacts, qOverload<int>(&QComboBox::activated), [this](int i) { let_contact(i - 1); });
	connect(m_in, &QListWidget::currentRowChanged, [this](int row) { m_out->setEnabled(row >= 0); });
	qtkit_choose_by_screen_reader(m_in, nullptr);
	connect(m_out, &QPushButton::clicked, [this]() { put_out(m_in->currentRow()); });
	connect(m_outside, &QLineEdit::editingFinished, [this]() {
		if (m_outside->isModified())
			reached_at(m_outside->text());
	});
	connect(m_let, &QPushButton::clicked, [this]() { let_in(m_new->text()); });
	connect(m_new, &QLineEdit::returnPressed, [this]() { let_in(m_new->text()); });
	/* COPIED AS A SECRET, sec 2045: left on the clipboard, the password was
	 * there for whatever was pasted next, and kept in a clipboard history.
	 * Marked for those, and taken off again half a minute later. */
	connect(m_give, &QPushButton::clicked, [this]() {
		qtkit_copy_secret(given());
		m_status->setText(tr("Copied, the password with it."));
	});
	connect(m_another, &QPushButton::clicked, [this]() { another_code(); });
	connect(m_copy, &QPushButton::clicked, [this]() {
		qtkit_copy_secret(code());
		m_status->setText(tr("The code is copied."));
	});
	fzn_answer_near(this, m_status);
	fzn_tab_as_read(this);
}

fzn_visitors_view::~fzn_visitors_view()
{
	m_audience->blockSignals(true);
	m_outside->blockSignals(true);
	delete m_rpc;
}

bool fzn_visitors_view::fail()
{
	m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
	return false;
}

bool fzn_visitors_view::refresh()
{
	fzn_keep_answer answer(m_status);
	std::vector<fzn_rpc_login_t> logins(LOGINS_MAX);
	std::vector<fzn_rpc_visitor_t> in;
	/* AN ARRAY IS NO ELEMENT for a vector, and the NDK's refuses one
	 * (fuzzypickles, inbox 20261215T1436Z). */
	struct door_admin {
		fzn_rpc_door_admin_t name;
	};
	std::vector<door_admin> admins(FZN_RPC_DOOR_ADMINS_MAX);
	std::vector<fzn_rpc_door_grant_t> grants;
	size_t n_logins = 0, n_admins = 0;
	char audience[17], text[FZN_RPC_VISIT_CODE_MAX + 1];

	if (fzn_rpc_door(&m_rpc->c, audience) != FZN_RPC_OK) {
		(void)fail();
		fzn_keep_answer::said(m_status);
		return m_rpc->c.answered;
	}
	/* A NODE BEFORE THE RULES has none to show, and its refusal is nobody's news. */
	(void)m_rules->refresh();
	m_rules->setVisible(m_rules->known());
	m_rules_in->setText(audience[0] || !m_rules->count() ? QString()
	                                                     : tr("It is open all the same to those let in on all your machines, below."));
	m_rules_in->setVisible(!m_rules_in->text().isEmpty());
	m_open->setChecked(audience[0] != '\0');
	m_box->setVisible(audience[0] != '\0');
	m_status->clear();
	if (!audience[0]) {
		answer.restore();
		return true;
	}
	if (!m_audience->hasFocus() || !m_audience->isModified())
		m_audience->setText(QString::fromLatin1(audience));
	if (fzn_rpc_login_list(&m_rpc->c, audience, logins.data(), logins.size(), &n_logins) != FZN_RPC_OK
	    || fzn_rpc_door_admins(&m_rpc->c, &admins.data()->name, admins.size(), &n_admins) != FZN_RPC_OK
	    || fzn_gui_every(in, [this](fzn_rpc_visitor_t *rows, size_t room, size_t *n) {
		       return fzn_rpc_visitors(&m_rpc->c, rows, room, n);
	       }) != FZN_RPC_OK) {
		(void)fail();
		fzn_keep_answer::said(m_status);
		return m_rpc->c.answered;
	}
	for (const QString &subject : std::as_const(m_subjects)) {
		std::vector<fzn_rpc_door_grant_t> of(FZN_RPC_DOOR_ADMINS_MAX);
		size_t n = 0;

		if (fzn_rpc_door_grants(&m_rpc->c, subject.toUtf8().constData(), of.data(), of.size(), &n) != FZN_RPC_OK) {
			(void)fail();
			fzn_keep_answer::said(m_status);
			return m_rpc->c.answered;
		}
		grants.insert(grants.end(), of.begin(), of.begin() + (std::ptrdiff_t)n);
	}
	{
		fzn_rpc_peer_list_resp_t contacts;

		memset(&contacts, 0, sizeof contacts);
		m_names.clear();
		if (fzn_rpc_peer_list(&m_rpc->c, &contacts) == FZN_RPC_OK)
			for (size_t i = 0; i < contacts.count; i++)
				m_names.insert(QStringLiteral("fuzznet:")
				                       + QString::fromLatin1(QByteArray((const char *)contacts.entries[i].root_pubkey, 32).toHex()),
				               QString::fromUtf8(contacts.entries[i].name, (int)contacts.entries[i].name_len));
		fzn_rpc_peer_list_release(&contacts);
	}
	{
		const QSignalBlocker quiet(m_logins);
		qtkit_keep_place kept(m_logins, 0, ROLE_PRINCIPAL);

		m_logins->clear();
		for (size_t i = 0; i < n_logins; i++) {
			const QString p = QString::fromUtf8(logins[i].principal);
			auto *item = new QListWidgetItem(named(p), m_logins);
			bool all = false;

			for (size_t k = 0; k < n_admins; k++)
				all = all || !strcmp(admins[k].name, logins[i].principal);
			item->setData(ROLE_PRINCIPAL, p);
			if (m_subjects.isEmpty()) {
				item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
				item->setCheckState(all ? Qt::Checked : Qt::Unchecked);
				continue;
			}
			/* WHAT THEY MAY OF THE PROGRAM, the widest of their own grants
			 * and everybody's, of any of its procedures. */
			int level = 0;

			for (size_t k = 0; k < grants.size(); k++)
				if ((!strcmp(grants[k].principal, logins[i].principal) || !strcmp(grants[k].principal, "any"))
				    && strchr(grants[k].rights, 'x'))
					level = qMax(level, strchr(grants[k].rights, 'w') ? 2 : 1);
			if (all)
				level = 3;
			item->setData(ROLE_LEVEL, level);
			item->setText(QStringLiteral("%1 -- %2").arg(item->text(), m_level->itemText(level)));
		}
	}
	/* THE CONTACTS TO LET IN, PUT BACK ONLY WHEN THEY DIFFER and never
	 * while their list is open (sec 1989, as sec 1735's choosers): a
	 * choice from it lets that person in, and a host's poll that cleared
	 * and filled it under an open list put another contact under the
	 * pointer. */
	{
		const QSignalBlocker quiet(m_contacts);
		QList<qtkit_combo_item> items;

		items.append({ tr("Let a contact in..."), QVariant() });
		for (auto it = m_names.constBegin(); it != m_names.constEnd(); ++it) {
			bool has = false;

			for (size_t i = 0; i < n_logins; i++)
				has = has || it.key() == QLatin1String(logins[i].principal);
			if (!has)
				items.append({ it.value(), it.key() });
		}
		/* BY NAME, then key: the names are held in a hash, whose order
		 * is a run's own and moves when a contact is added. */
		std::sort(items.begin() + 1, items.end(), [](const qtkit_combo_item &a, const qtkit_combo_item &b) {
			const int c = QString::localeAwareCompare(a.text, b.text);
			return c ? c < 0 : a.data.toString() < b.data.toString();
		});
		(void)qtkit_fill_combo(m_contacts, items, 0);
	}
	m_contacts->setVisible(m_contacts->count() > 1);
	m_logins->updateGeometry();
	m_logins->setVisible(n_logins != 0);
	m_level->setVisible(n_logins != 0 && !m_subjects.isEmpty());
	{
		const QSignalBlocker quiet(m_level);
		QListWidgetItem *item = m_logins->currentItem();

		m_level->setEnabled(item != nullptr);
		if (item)
			m_level->setCurrentIndex(item->data(ROLE_LEVEL).toInt());
	}
	m_who_label->setText(n_logins && !m_subjects.isEmpty() ? tr("What each may do. Choose one to change it.")
	                     : n_logins ? tr("Ticked may do everything on this machine; the others only what its settings let them.")
	                              : tr("Nobody has a login for %1 yet. Let somebody in by a name.")
	                                        .arg(QString::fromLatin1(audience)));
	{
		const QSignalBlocker quiet(m_in);
		qtkit_keep_place kept(m_in, 0, ROLE_PRINCIPAL);

		m_in->clear();
		for (size_t i = 0; i < in.size(); i++) {
			const QString p = QString::fromUtf8(in[i].principal);
			auto *item = new QListWidgetItem(tr("%1, in for %2").arg(named(p), for_how_long(in[i].in_s)), m_in);

			item->setData(ROLE_PRINCIPAL, p);
		}
	}
	m_in->updateGeometry();
	m_in->setVisible(!in.empty());
	m_out->setVisible(!in.empty());
	m_out->setEnabled(m_in->currentRow() >= 0);
	m_in_label->setText(!in.empty() ? tr("Logged in here now") : tr("Nobody is logged in here now."));
	if (fzn_rpc_visit_code(&m_rpc->c, text, sizeof text) == FZN_RPC_OK) {
		m_code->setText(QString::fromLatin1(text));
		m_qr->show_text(QString::fromLatin1(text), FZN_QR_LEVEL_M);
	} else {
		/* NO ADDRESS OF ITS OWN, commonly: the node says what to set. */
		m_code->clear();
		m_qr->show_text(QString(), FZN_QR_LEVEL_M);
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
	}
	{
		char at[FZN_RPC_VISIT_WHERE_MAX + 1], outside[FZN_RPC_VISIT_WHERE_MAX + 1] = "";
		int inside = 0;
		const bool known = !m_code->text().isEmpty() && fzn_rpc_visit_where(&m_rpc->c, at, &inside) == FZN_RPC_OK;

		if (known && fzn_rpc_visit_outside(&m_rpc->c, outside) == FZN_RPC_OK
		    && (!m_outside->hasFocus() || !m_outside->isModified()))
			m_outside->setText(QString::fromUtf8(outside));
		if (known)
			m_where->setText(inside ? tr("It says %1, which only your own network reaches. For somebody outside, have your "
			                             "router pass a port on to this machine, and say here where that is:")
			                                  .arg(QString::fromUtf8(at))
			                        : tr("It says %1. Where people outside find this machine, if somewhere else:")
			                                  .arg(QString::fromUtf8(at)));
		m_where->setVisible(known);
		m_outside->setVisible(known);
	}
	m_copy->setEnabled(!m_code->text().isEmpty());
	m_qr->setVisible(m_qr->has_code());
	answer.restore();
	return true;
}

QString fzn_visitors_view::by_rule() const { return m_rules_in->text(); }

bool fzn_visitors_view::open(const QString &audience)
{
	const QByteArray word = audience.trimmed().toUtf8();

	if (word.isEmpty() || fzn_rpc_door_set(&m_rpc->c, word.constData()) != FZN_RPC_OK) {
		m_open->setChecked(!m_box->isHidden());
		if (!word.isEmpty())
			return fail();
		m_status->setText(tr("Say which logins: a word, such as config."));
		return false;
	}
	m_audience->setModified(false);
	fzn_keep_answer::drop(m_status);
	return refresh();
}

bool fzn_visitors_view::shut()
{
	if (fzn_rpc_door_set(&m_rpc->c, nullptr) != FZN_RPC_OK) {
		m_open->setChecked(true);
		return fail();
	}
	m_status->setText(tr("Nobody may log in to configure this machine, and whoever was in is out."));
	return refresh();
}

bool fzn_visitors_view::allow_all(int row, bool all)
{
	QListWidgetItem *item = row >= 0 ? m_logins->item(row) : nullptr;

	if (!item)
		return false;
	const QString principal = item->data(ROLE_PRINCIPAL).toString();

	if (fzn_rpc_door_admin_set(&m_rpc->c, principal.toUtf8().constData(), all) != FZN_RPC_OK) {
		(void)fail();
		(void)refresh();
		return false;
	}
	m_status->setText(all ? tr("%1 may do everything on this machine.").arg(named(principal))
	                      : tr("%1 may do only what this machine's settings let them.").arg(named(principal)));
	return refresh();
}

void fzn_visitors_view::offer(const QString &subject, const QString &label) { offer(QStringList{ subject }, label); }

void fzn_visitors_view::offer(const QStringList &subjects, const QString &label)
{
	m_subjects = subjects;
	m_label = label;
	m_rules->offer(subjects, label);
	m_level->clear();
	m_level->addItems({ tr("nothing"), tr("look at %1").arg(label), tr("change %1").arg(label),
	                    tr("everything on this machine") });
}

bool fzn_visitors_view::level_set(const QString &principal, int level)
{
	std::vector<fzn_rpc_door_subject_t> subjects((size_t)m_subjects.size());

	for (size_t i = 0; i < subjects.size(); i++)
		snprintf(subjects[i].name, sizeof subjects[i].name, "%s", m_subjects.at((int)i).toUtf8().constData());
	return fzn_rpc_visitor_allow(&m_rpc->c, principal.toUtf8().constData(), level, subjects.data(), subjects.size())
	       == FZN_RPC_OK;
}

bool fzn_visitors_view::let_in(const QString &name)
{
	const QString who = name.trimmed(), principal = who.contains(QLatin1Char(':')) ? who : QStringLiteral("login:") + who;
	std::vector<fzn_rpc_door_subject_t> subjects((size_t)m_subjects.size());
	fzn_rpc_let_t told;

	m_given->hide();
	m_given->clear();
	m_for_them.clear();
	m_give->hide();
	if (who.isEmpty()) {
		m_status->setText(tr("Say who: a name they log in by."));
		return false;
	}
	/* BY THEIR CARD, sec 1878: a contact from now on, and let in as one is. */
	if (who.startsWith(QLatin1String("FZC1:"))) {
		const QByteArray card = who.simplified().remove(QLatin1Char(' ')).toUtf8();
		char by[FZN_RPC_CARD_WHO_MAX + 1], called[FZN_RPC_PEER_NAME_MAX + 1];

		if (fzn_rpc_contact_by_card(&m_rpc->c, card.constData(), (size_t)card.size(), by, called) != FZN_RPC_OK)
			return fail();
		m_new->clear();
		if (!refresh())
			return false;
		for (int i = 1; i < m_contacts->count(); i++)
			if (m_contacts->itemData(i).toString() == QLatin1String(by))
				return let_contact(i - 1);
		m_status->setText(tr("%1 is let in already.").arg(QString::fromUtf8(called)));
		return true;
	}
	for (size_t i = 0; i < subjects.size(); i++)
		snprintf(subjects[i].name, sizeof subjects[i].name, "%s", m_subjects.at((int)i).toUtf8().constData());
	/* ONE WHO HAS A LOGIN HERE keeps what they may: a name typed again is no
	 * word that they should have less. */
	int level = subjects.empty() ? FZN_RPC_LET_NOTHING : FZN_RPC_LET_LOOK;
	for (int i = 0; i < m_logins->count(); i++) {
		const QListWidgetItem *item = m_logins->item(i);

		if (item->data(ROLE_PRINCIPAL).toString() != principal)
			continue;
		if (subjects.empty())
			level = item->checkState() == Qt::Checked ? FZN_RPC_LET_ALL : FZN_RPC_LET_NOTHING;
		else
			level = qMax(level, item->data(ROLE_LEVEL).toInt());
	}
	memset(&told, 0, sizeof told);
	const bool done = fzn_rpc_visitor_let(&m_rpc->c, principal.toUtf8().constData(), level, subjects.data(),
	                                      subjects.size(), &told)
	                  == FZN_RPC_OK;
	if (!done) {
		(void)fail();
		if (!told.password[0]) {
			(void)refresh();
			return false;
		}
	}
	m_new->clear();
	const QString password = QString::fromLatin1(told.password);

	memset(told.password, 0, sizeof told.password);
	/* MADE AND NOT ANSWERED FOR, sec 2028: it may be set or not, and is shown
	 * either way, with what to do if it is not the one. */
	if (!done && !password.isEmpty() && told.password_state == FZN_RPC_PASSWORD_NONE)
		m_status->setText(tr("The node did not answer for the password made for %1: it may be set or not. It is shown "
		                     "below: give it to them, and if it does not let them in, make them another among the "
		                     "logins.")
		                          .arg(who));
	else if (!done)
		; /* what went wrong stands, and the password set is shown all the same */
	else if (told.password_state == FZN_RPC_PASSWORD_SHORT || told.password_state == FZN_RPC_PASSWORD_MANAGED)
		m_status->setText(tr("%1 has a password this machine takes from nobody: give them one of 15 characters or more, "
		                     "among the logins. What else they log in to then asks for it too.").arg(who));
	else if (m_subjects.isEmpty())
		m_status->setText(tr("%1 may log in. Tick them to let them do everything.").arg(who));
	else
		m_status->setText(tr("%1 may log in: %2. Choose them to change that.").arg(who, m_level->itemText(level)));
	const bool ok = refresh() && done;

	/* WITH NO CODE, this machine having no address to give, a password just made
	 * is shown still: nobody can be told it again. */
	if (code().isEmpty()) {
		m_status->setText(tr("%1 has a login, and there is no code to give them yet: %2")
		                          .arg(who, QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
		if (password.isEmpty())
			return ok;
		m_for_them = tr("Name: %1\nPassword: %2").arg(who, password);
		m_given->setText(tr("Their name is %1, and the password, shown only now,\n%2").arg(who, password));
		m_given->show();
		m_give->show();
		return ok;
	}
	m_for_them = password.isEmpty() ? tr("Code: %1\nName: %2\nPassword: the one you have").arg(code(), who)
	                                : tr("Code: %1\nName: %2\nPassword: %3").arg(code(), who, password);
	/* THE CODE IS BELOW, and in what is copied: it breaks nowhere, and as a
	 * line here made the window as wide as itself. */
	m_given->setText(password.isEmpty() ? tr("Give them the code below. Their name is %1, and the password the one they have.").arg(who)
	                                    : tr("Give them the code below, the name %1 and the password\n%2").arg(who, password));
	m_given->show();
	m_give->show();
	return ok;
}

QString fzn_visitors_view::given() const { return m_for_them; }

bool fzn_visitors_view::allow(int row, int level)
{
	QListWidgetItem *item = row >= 0 ? m_logins->item(row) : nullptr;

	if (!item || m_subjects.isEmpty() || level < 0 || level > 3)
		return false;
	const QString principal = item->data(ROLE_PRINCIPAL).toString();

	if (!level_set(principal, level)) {
		(void)fail();
		(void)refresh();
		return false;
	}
	m_status->setText(level ? tr("%1 may now: %2.").arg(named(principal), m_level->itemText(level))
	                        : tr("%1 may do nothing here now.").arg(named(principal)));
	return refresh();
}

bool fzn_visitors_view::let_contact(int row)
{
	const QString principal = row >= 0 ? m_contacts->itemData(row + 1).toString() : QString();

	if (principal.isEmpty())
		return false;
	if (fzn_rpc_login_set(&m_rpc->c, m_audience->text().toUtf8().constData(), principal.toUtf8().constData(), "")
	    != FZN_RPC_OK)
		return fail();
	m_status->setText((m_subjects.isEmpty()
	                           ? tr("%1 may log in from any device of theirs, with no password. Tick them to let them do everything.")
	                           : tr("%1 may log in from any device of theirs, with no password. Choose what they may do."))
	                          .arg(named(principal)));
	return refresh();
}

QStringList fzn_visitors_view::contacts() const
{
	QStringList out;

	for (int i = 1; i < m_contacts->count(); i++)
		out.append(m_contacts->itemText(i));
	return out;
}

bool fzn_visitors_view::another_code()
{
	char text[FZN_RPC_VISIT_CODE_MAX + 1];

	if (!m_again.confirmed(QStringLiteral("code"))) {
		m_status->setText(tr("Every code given before will open nothing, and people need the new one. Press again to make it."));
		return false;
	}
	if (fzn_rpc_visit_code_new(&m_rpc->c, text, sizeof text) != FZN_RPC_OK)
		return fail();
	m_status->setText(tr("This is the code now. Whoever is logged in stays in."));
	return refresh();
}

bool fzn_visitors_view::reached_at(const QString &where)
{
	const QString at = where.simplified();

	if (fzn_rpc_visit_outside_set(&m_rpc->c, at.isEmpty() ? nullptr : at.toUtf8().constData()) != FZN_RPC_OK)
		return fail();
	m_outside->setModified(false);
	m_status->setText(tr("The code is another now. Give people this one."));
	return refresh();
}

QString fzn_visitors_view::where() const { return m_where->isHidden() ? QString() : m_where->text(); }

bool fzn_visitors_view::put_out(int row)
{
	QListWidgetItem *item = row >= 0 ? m_in->item(row) : nullptr;

	if (!item)
		return false;
	const QString principal = item->data(ROLE_PRINCIPAL).toString();

	if (fzn_rpc_visitor_out(&m_rpc->c, principal.toUtf8().constData()) != FZN_RPC_OK)
		return fail();
	/* A CONTACT'S OWN KEY lets them in again at their next ask (sec 1857). */
	m_status->setText(principal.startsWith(QStringLiteral("fuzznet:"))
	                          ? tr("%1 is out, and comes in again when they next ask. Take their login away to keep them out.")
	                                    .arg(named(principal))
	                          : tr("%1 is out.").arg(named(principal)));
	return refresh();
}

bool fzn_visitors_view::is_open() const { return !m_box->isHidden(); }
QString fzn_visitors_view::code() const { return m_code->text(); }
QString fzn_visitors_view::status() const { return m_status->text(); }

QStringList fzn_visitors_view::logins() const
{
	QStringList out;

	for (int i = 0; i < m_logins->count(); i++)
		out.append(!m_subjects.isEmpty() ? m_logins->item(i)->text() : (m_logins->item(i)->checkState() == Qt::Checked ? QStringLiteral("[x] ") : QStringLiteral("[ ] "))
		           + m_logins->item(i)->text());
	return out;
}

QStringList fzn_visitors_view::visitors() const
{
	QStringList out;

	for (int i = 0; i < m_in->count(); i++)
		out.append(m_in->item(i)->text());
	return out;
}
