/* Who may log in, as a widget: gui/logins_view.h, sec 1737. */
#include "logins_view.h"
#include "answer_near.h"
#include "keep_place.h"
#include "plain_label.h"
#include <qtkit/qtkit_list.h>
#include <qtkit/qtkit_sheet.h>

#include "rpc_ask.h"
#include "tab_as_read.h"

#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QRandomGenerator>
#include <QSignalBlocker>
#include <QVBoxLayout>

#include <vector>

#include <stdlib.h>

/* The most logins shown: a household's guests, an office's people. */
#define LOGINS_MAX 1024u

/* A ROW'S ITEM carries its principal and attributes as the node listed
 * them, so a change writes back exactly those bytes. */
#define ROLE_PRINCIPAL (Qt::UserRole)
#define ROLE_ATTRIBUTES (Qt::UserRole + 1)
/* A DEVICE'S ITEM its certificate's SHA-256, whole. */
#define ROLE_PRINT (Qt::UserRole)
/* A device that checks passwords, or could: its key is ROLE_PRINT, with its
 * name and whether it does. */
#define ROLE_DEVICE (Qt::UserRole + 1)
#define ROLE_CHECKS (Qt::UserRole + 2)

static QString failed_words(const fzn_gui_rpc *r)
{
	return QString::fromUtf8(fzn_gui_rpc_silent(r));
}

/* A LOGIN AS A PERSON READS IT (sec 1800): the estate's own kind without
 * the `login:` that tells the node its source -- a person types "alice",
 * and the list, the field and the view's sentences said "login:alice".
 * Any other source is said whole, since it is what tells two apart. */
static QString shown_name(const QString &principal)
{
	return principal.startsWith(QLatin1String("login:")) ? principal.mid(6) : principal;
}

fzn_logins_view::fzn_logins_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc)
{
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);

	auto *intro = fzn_plain_label(tr("Who may log in -- to your wifi, say. A login lets someone "
	                                 "in and nothing more: it makes nobody a device or a contact "
	                                 "of yours."),
	                              this);
	intro->setWordWrap(true);
	auto *for_label = fzn_plain_label(tr("Logins for"), this);
	m_audience = new QLineEdit(QStringLiteral("network"), this);
	m_audience->setAccessibleName(tr("What the logins are for"));
	m_audience->setToolTip(fzn_plain_tip(tr("The program's word for what a login lets someone into: "
	                                        "network is the wifi.")));
	for_label->setBuddy(m_audience);
	m_list = new QListWidget(this);
	m_list->setAccessibleName(tr("Logins"));
	m_list->setWordWrap(true);
	m_list->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);

	auto *who_label = fzn_plain_label(tr("Who"), this);
	m_who = new QLineEdit(this);
	/* A PHONE'S KEYBOARD capitalises otherwise, and another spelling is refused as a
	 * wrong password is (fuzzypickles, 2026-12-16). */
	m_who->setInputMethodHints(Qt::ImhNoAutoUppercase | Qt::ImhNoPredictiveText);
	m_who->setPlaceholderText(tr("a name, such as alice"));
	m_who->setAccessibleName(tr("Who may log in"));
	who_label->setBuddy(m_who);
	auto *attr_label = fzn_plain_label(tr("What it carries"), this);
	m_attributes = new QLineEdit(this);
	m_attributes->setPlaceholderText(tr("such as vlan=20"));
	m_attributes->setAccessibleName(tr("What the login carries"));
	attr_label->setBuddy(m_attributes);
	auto *pw_label = fzn_plain_label(tr("Password"), this);
	m_password = new QLineEdit(this);
	m_password->setEchoMode(QLineEdit::Password);
	m_password->setPlaceholderText(tr("left empty, kept as it is"));
	m_password->setAccessibleName(tr("Password"));
	pw_label->setBuddy(m_password);
	m_make = new QPushButton(tr("Make one"), this);
	m_make->setToolTip(fzn_plain_tip(tr("A password nobody guesses, shown to be written down. One that lets "
	                                    "somebody in to configure a machine has 15 characters or more.")));

	m_devices_box = new QWidget(this);
	auto *dev_label = fzn_plain_label(tr("Their devices, each with a certificate of its own"), m_devices_box);
	dev_label->setWordWrap(true);
	m_devices = new QListWidget(m_devices_box);
	m_devices->setAccessibleName(tr("The devices of the chosen login"));
	m_devices->setWordWrap(true);
	m_devices->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
	/* AS TALL AS ITS ROWS, so two phones do not push the rest off a phone. */
	m_devices->setSizeAdjustPolicy(QAbstractScrollArea::AdjustToContents);
	m_devices->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Maximum);
	m_device_remove = new QPushButton(tr("Take this device away"), m_devices_box);
	m_device_remove->setEnabled(false);
	auto *dev_col = new QVBoxLayout(m_devices_box);
	dev_col->setContentsMargins(0, 0, 0, 0); /* qtty-allow: none at all, in pixels or cells */
	dev_col->addWidget(dev_label);
	dev_col->addWidget(m_devices);
	dev_col->addWidget(m_device_remove, 0, Qt::AlignLeft);
	m_devices_box->hide();

	/* WHO CHECKS THE PASSWORDS, sec 1754. */
	m_checks_box = new QWidget(this);
	auto *checks_label = fzn_plain_label(tr("Your devices that check these passwords"), m_checks_box);
	checks_label->setWordWrap(true);
	m_checks = new QListWidget(m_checks_box);
	m_checks->setAccessibleName(tr("Your devices, and which of them check passwords"));
	m_checks->setWordWrap(true);
	m_checks->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
	m_checks->setSizeAdjustPolicy(QAbstractScrollArea::AdjustToContents);
	m_checks->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Maximum);
	m_checks_note = fzn_plain_label(m_checks_box);
	m_checks_note->setWordWrap(true);
	m_let_check = new QPushButton(tr("Let it check passwords too..."), m_checks_box);
	m_let_check->setEnabled(false);
	auto *checks_col = new QVBoxLayout(m_checks_box);
	checks_col->setContentsMargins(0, 0, 0, 0); /* qtty-allow: none at all, in pixels or cells */
	checks_col->addWidget(checks_label);
	checks_col->addWidget(m_checks);
	checks_col->addWidget(m_checks_note);
	checks_col->addWidget(m_let_check, 0, Qt::AlignLeft);
	m_checks_box->hide();

	m_save = new QPushButton(tr("Save"), this);
	m_save->setAccessibleName(tr("Save the login"));
	m_remove = new QPushButton(tr("Remove"), this);
	m_remove->setAccessibleName(tr("Remove the chosen login"));
	m_try = new QPushButton(tr("Try"), this);
	m_try->setAccessibleName(tr("Try the login with its password"));
	m_refresh = new QPushButton(tr("Refresh"), this);
	m_older = new QPushButton(tr("Let older devices in..."), this);
	m_older->setObjectName(QStringLiteral("older_devices"));
	m_older->setToolTip(fzn_plain_tip(tr("Phones and VPNs that prove a password only by MSCHAPv2, the "
	                                     "older method.")));
	m_older->hide();
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);

	/* STACKED, label over field: the same at a phone's width as at a desk's. */
	/* REFRESH BESIDE WHAT IT READS, so the acts on a login fit one row at
	 * a cover screen's 320 px -- four buttons there did not, in a
	 * terminal's cells (qtty_render_test). */
	auto *top = new QHBoxLayout;
	top->addWidget(for_label);
	top->addWidget(m_audience, 1);
	top->addWidget(m_refresh);
	auto *acts = new QHBoxLayout;
	acts->addWidget(m_save);
	acts->addWidget(m_remove);
	acts->addWidget(m_try);
	acts->addStretch(1);
	auto *col = new QVBoxLayout(this);
	col->addWidget(intro);
	col->addLayout(top);
	col->addWidget(m_list, 1);
	col->addWidget(m_older, 0, Qt::AlignLeft);
	col->addWidget(who_label);
	col->addWidget(m_who);
	col->addWidget(attr_label);
	col->addWidget(m_attributes);
	col->addWidget(pw_label);
	auto *pw_row = new QHBoxLayout;
	pw_row->addWidget(m_password, 1);
	pw_row->addWidget(m_make);
	col->addLayout(pw_row);
	col->addLayout(acts);
	col->addWidget(m_status);
	col->addWidget(m_devices_box);
	col->addWidget(m_checks_box);

	connect(m_list, &QListWidget::currentRowChanged, [this](int row) { choose(row); });
	qtkit_choose_by_screen_reader(m_list, nullptr);
	connect(m_devices, &QListWidget::currentRowChanged,
	        [this](int row) { m_device_remove->setEnabled(row >= 0); });
	qtkit_choose_by_screen_reader(m_devices, nullptr);
	connect(m_checks, &QListWidget::currentRowChanged, [this](int row) {
		QListWidgetItem *item = row >= 0 ? m_checks->item(row) : nullptr;

		m_let_check->setEnabled(item && !item->data(ROLE_CHECKS).toBool());
	});
	qtkit_choose_by_screen_reader(m_checks, nullptr);
	connect(m_let_check, &QPushButton::clicked, [this]() { let_check(); });
	connect(m_device_remove, &QPushButton::clicked, [this]() { remove_device(); });
	connect(m_audience, &QLineEdit::editingFinished, [this]() {
		m_chosen.clear();
		fzn_keep_answer::drop(m_status);
		refresh();
	});
	connect(m_save, &QPushButton::clicked, [this]() { save(); });
	connect(m_make, &QPushButton::clicked, [this]() { make_password(); });
	/* TYPED OVER, or emptied, it is hidden as any password is. */
	connect(m_password, &QLineEdit::textEdited, [this]() { m_password->setEchoMode(QLineEdit::Password); });
	connect(m_remove, &QPushButton::clicked, [this]() { remove(); });
	connect(m_try, &QPushButton::clicked, [this]() { try_login(); });
	connect(m_older, &QPushButton::clicked, [this]() { turn_older(); });
	connect(m_refresh, &QPushButton::clicked, [this]() { refresh(); });
	m_remove->setEnabled(false);
	/* AN ACT's ANSWER UNDER THE ACT, sec 1731. */
	fzn_answer_near(this, m_status);
	fzn_tab_as_read(this);
}

fzn_logins_view::~fzn_logins_view()
{
	/* QUIET FIRST: hidden as it is destroyed, the audience's field loses
	 * focus and says its editing finished, which would refresh through
	 * the client freed below. */
	m_audience->blockSignals(true);
	delete m_rpc;
}

static QString audience_of(const QLineEdit *e)
{
	return e->text().trimmed();
}

bool fzn_logins_view::refresh()
{
	auto *rows = (fzn_rpc_login_t *)calloc(LOGINS_MAX, sizeof(fzn_rpc_login_t));
	size_t count = 0, i;
	/* THE ANSWER TO THE LAST ACT KEPT across a refresh, sec 1733. */
	fzn_keep_answer answer(m_status);
	const QByteArray audience = audience_of(m_audience).toUtf8();

	if (!rows)
		return false;
	if (fzn_rpc_login_list(&m_rpc->c, audience.constData(), rows, LOGINS_MAX, &count) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		fzn_keep_answer::said(m_status);
		free(rows);
		return m_rpc->c.answered;
	}
	{
		/* THE ROW CHOSEN KEPT across a host's refresh, sec 1225 -- put back
		 * while the list is quiet, so the fields a person is typing in are
		 * not filled again from it every poll. */
		const QSignalBlocker quiet(m_list);
		qtkit_keep_place kept(m_list, 0, ROLE_PRINCIPAL);

		m_list->clear();
		for (i = 0; i < count; i++) {
			const QString p = QString::fromUtf8(rows[i].principal);
			const QString a = QString::fromUtf8(rows[i].attributes);
			auto *item = new QListWidgetItem(a.isEmpty() ? shown_name(p)
			                                             : QStringLiteral("%1 -- %2").arg(shown_name(p), a),
			                                 m_list);
			item->setData(ROLE_PRINCIPAL, p);
			item->setData(ROLE_ATTRIBUTES, a);
		}
	}
	free(rows);
	/* WHOSE CERTIFICATES, the chosen login's shown. A node before them has
	 * none, and is no failure. */
	{
		auto *certs = (fzn_rpc_login_certificate_t *)calloc(LOGINS_MAX, sizeof(fzn_rpc_login_certificate_t));
		size_t n = 0;

		if (certs && fzn_rpc_login_certificates(&m_rpc->c, certs, LOGINS_MAX, &n) == FZN_RPC_OK) {
			m_certificates.clear();
			for (i = 0; i < n; i++)
				m_certificates.append({ QString::fromUtf8(certs[i].principal),
				                        QString::fromUtf8(certs[i].label),
				                        QByteArray((const char *)certs[i].sha256, 32) });
		}
		free(certs);
		show_devices();
	}
	/* OLDER DEVICES, offered where the node knows of them. */
	{
		int taken = 0;
		const bool known = fzn_rpc_login_form(&m_rpc->c, audience.constData(), "mschap", &taken) == FZN_RPC_OK;

		m_older->setVisible(known);
		m_older_taken = known && taken;
		m_older->setText(m_older_taken ? tr("Stop letting older devices in...") : tr("Let older devices in..."));
	}
	show_checkers(audience);
	m_remove->setEnabled(m_list->currentItem() && m_list->currentItem()->isSelected());
	m_status->setText(count ? QString() : tr("Nobody may log in to %1 yet.")
	                                              .arg(QString::fromUtf8(audience)));
	answer.restore();
	return true;
}

void fzn_logins_view::set_audience(const QString &audience)
{
	m_audience->setText(audience);
	m_chosen.clear();
	fzn_keep_answer::drop(m_status);
	refresh();
}

void fzn_logins_view::choose(int row)
{
	QListWidgetItem *item = row >= 0 ? m_list->item(row) : nullptr;

	if (row >= 0 && m_list->currentRow() != row) {
		m_list->setCurrentRow(row);
		return;
	}
	m_remove->setEnabled(item != nullptr);
	if (!item)
		return;
	m_who->setText(shown_name(item->data(ROLE_PRINCIPAL).toString()));
	m_attributes->setText(item->data(ROLE_ATTRIBUTES).toString());
	m_attributes_given = m_attributes->text().trimmed();
	m_password->clear();
	m_chosen = item->data(ROLE_PRINCIPAL).toString();
	show_devices();
}

void fzn_logins_view::show_devices()
{
	/* THE DEVICE CHOSEN KEPT across a refresh, as the login is. */
	{
		const QSignalBlocker quiet(m_devices);
		qtkit_keep_place kept(m_devices, 0, ROLE_PRINT);

		m_devices->clear();
		for (const certificate &c : m_certificates) {
			if (c.principal != m_chosen)
				continue;
			const QString print = QString::fromLatin1(c.sha256.left(8).toHex());
			auto *item = new QListWidgetItem(c.label.isEmpty() ? tr("a device, certificate %1").arg(print)
			                                                   : QStringLiteral("%1 -- %2").arg(c.label, print),
			                                 m_devices);
			item->setData(ROLE_PRINT, c.sha256);
		}
	}
	m_device_remove->setEnabled(m_devices->currentRow() >= 0);
	m_devices->updateGeometry();
	m_devices_box->setVisible(m_devices->count() > 0);
}

void fzn_logins_view::choose_device(int row) { m_devices->setCurrentRow(row); }

bool fzn_logins_view::remove_device()
{
	QListWidgetItem *item = m_devices->currentItem();

	if (!item) {
		m_status->setText(tr("Choose a device to take away."));
		return false;
	}
	const QByteArray print = item->data(ROLE_PRINT).toByteArray();
	const QString name = item->text();
	if (!m_again.confirmed(QStringLiteral("device ") + QString::fromLatin1(print.toHex()))) {
		m_status->setText(tr("Press it again to take %1 away from %2: it can no longer log in "
		                     "anywhere.").arg(name, shown_name(m_chosen)));
		return false;
	}
	if (print.size() != 32
	    || fzn_rpc_login_certificate_remove(&m_rpc->c, (const uint8_t *)print.constData())
	               != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	m_devices->setCurrentRow(-1);
	refresh();
	m_status->setText(tr("%1 can no longer log in as %2.").arg(name, shown_name(m_chosen)));
	return true;
}

QStringList fzn_logins_view::devices() const
{
	QStringList out;

	for (int i = 0; m_devices_box->isVisibleTo(this) && i < m_devices->count(); i++)
		out << m_devices->item(i)->text();
	return out;
}

void fzn_logins_view::fill(const QString &who, const QString &attributes, const QString &password)
{
	m_who->setText(who);
	m_attributes->setText(attributes);
	m_attributes_given.clear();
	m_password->setText(password);
}

QString fzn_logins_view::who() const
{
	const QString w = m_who->text().trimmed();

	/* A NAME WITHOUT A SOURCE is the estate's own kind of login. */
	if (w.isEmpty() || w.contains(QLatin1Char(':')))
		return w;
	return QStringLiteral("login:") + w;
}

QString fzn_logins_view::make_password()
{
	/* NONE THAT READS AS ANOTHER: no 0, 1, l or o, so 32 of them, five bits each. */
	static const char LETTERS[] = "abcdefghijkmnpqrstuvwxyz23456789";
	QString out;

	for (int i = 0; i < 20; i++) {
		if (i && i % 5 == 0)
			out += QLatin1Char('-');
		out += QLatin1Char(LETTERS[QRandomGenerator::system()->bounded(32)]);
	}
	m_password->setEchoMode(QLineEdit::Normal);
	m_password->setText(out);
	m_status->setText(tr("Write it down or tell them, then Save: it is not shown again."));
	return out;
}

bool fzn_logins_view::save()
{
	const QString principal = who();
	const QByteArray audience = audience_of(m_audience).toUtf8(), p = principal.toUtf8();
	QByteArray a = m_attributes->text().trimmed().toUtf8(), pw = m_password->text().toUtf8();

	if (principal.isEmpty()) {
		m_status->setText(tr("Say who may log in first."));
		return false;
	}
	/* WHAT THE LOGIN CARRIES LEFT AS IT IS where nobody typed in it, sec 2420: a password set
	 * anew for one whose name was typed wrote the empty field over its network, and for one
	 * chosen, what the list said before another window changed it. */
	if (!m_attributes->isModified() && m_attributes->text().trimmed() == m_attributes_given) {
		auto *rows = (fzn_rpc_login_t *)calloc(LOGINS_MAX, sizeof(fzn_rpc_login_t));
		size_t count = 0;
		const int rc = rows ? fzn_rpc_login_list(&m_rpc->c, audience.constData(), rows, LOGINS_MAX, &count) : FZN_RPC_ERR_SEND_FAILED;

		for (size_t i = 0; rc == FZN_RPC_OK && i < count; i++)
			if (p == rows[i].principal)
				a = rows[i].attributes;
		free(rows);
		if (rc != FZN_RPC_OK) {
			m_status->setText(rows ? failed_words(m_rpc) : tr("Out of memory."));
			pw.fill('\0');
			return false;
		}
	}
	if (fzn_rpc_login_set(&m_rpc->c, audience.constData(), p.constData(), a.constData()) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		pw.fill('\0');
		return false;
	}
	/* AS IT IS NOW: put back to what it was before this, it was taken for not typed in. */
	m_attributes_given = QString::fromUtf8(a);
	m_attributes->setModified(false);
	const bool with_password = !pw.isEmpty();

	if (with_password) {
		const int rc = fzn_rpc_login_password(&m_rpc->c, p.constData(), pw.constData());

		pw.fill('\0');
		/* KEPT UNTIL THE ANSWER IS READ, sec 2028: cleared first, a password the
		 * node set without answering for it was one nobody had seen, a "Make one"
		 * gone for good. Refused, it stays to be saved again; not answered for,
		 * it may be set, so it stays shown to be written down. */
		if (rc != FZN_RPC_OK) {
			const QString kept = m_password->text();
			const QLineEdit::EchoMode echo = m_password->echoMode();
			const bool silent = fzn_gui_rpc_unanswered(m_rpc);
			const QString why = failed_words(m_rpc);

			refresh();
			m_password->setText(kept);
			m_password->setEchoMode(silent ? QLineEdit::Normal : echo);
			m_status->setText(silent ? tr("%1 may log in, and the node did not answer for the password: it may be set or "
			                              "not. It is shown above: write it down and Save again to be sure it is the "
			                              "one, or Make one for another.")
			                                   .arg(shown_name(principal))
			                         : tr("%1 may log in, but the password was not kept: %2. It is still above, to "
			                              "Save again.")
			                                   .arg(shown_name(principal), why));
			return false;
		}
		m_password->clear();
		m_password->setEchoMode(QLineEdit::Password);
	}
	/* A PASSWORD THE MACHINE'S DOOR TAKES FROM NOBODY answers there as a wrong one, so
	 * it is said here, where it was set (fuzzypickles, 2026-12-16). */
	int state = FZN_RPC_PASSWORD_NONE;
	const bool shut_out = with_password && audience == "config"
	                      && fzn_rpc_login_password_state(&m_rpc->c, p.constData(), &state) == FZN_RPC_OK
	                      && state == FZN_RPC_PASSWORD_SHORT;

	refresh();
	m_status->setText(shut_out ? tr("%1 may log in to %2, but with this password not to a machine from outside: that takes "
	                                "one of 15 characters or more.")
	                                     .arg(shown_name(principal), QString::fromUtf8(audience))
	                           : tr("%1 may log in to %2.").arg(shown_name(principal), QString::fromUtf8(audience)));
	return true;
}

bool fzn_logins_view::remove()
{
	QListWidgetItem *item = m_list->currentItem();
	const QByteArray audience = audience_of(m_audience).toUtf8();

	if (!item) {
		m_status->setText(tr("Choose a login to remove."));
		return false;
	}
	const QString principal = item->data(ROLE_PRINCIPAL).toString();
	const QByteArray p = principal.toUtf8();
	if (!m_again.confirmed(QStringLiteral("login ") + QString::fromUtf8(audience) + QLatin1Char(' ')
	                       + principal)) {
		m_status->setText(tr("Press Remove again: %1 will no longer log in to %2.")
		                          .arg(shown_name(principal), QString::fromUtf8(audience)));
		return false;
	}
	if (fzn_rpc_login_remove(&m_rpc->c, audience.constData(), p.constData()) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	m_list->setCurrentRow(-1);
	m_chosen.clear();
	m_who->clear();
	m_attributes->clear();
	m_attributes_given.clear();
	refresh();
	m_status->setText(tr("%1 may no longer log in to %2.").arg(shown_name(principal), QString::fromUtf8(audience)));
	return true;
}

void fzn_logins_view::show_checkers(const QByteArray &audience)
{
	std::vector<fzn_rpc_login_authority_t> who(16);
	auto *hosts = new fzn_gui_siblings;
	size_t n = 0, i, j, there = 0;
	int rc;

	/* AS MANY AS THERE ARE, told how many and asked again with room (sec 1825). */
	while ((rc = fzn_rpc_login_authorities(&m_rpc->c, audience.constData(), who.data(), who.size(), &n))
	       == FZN_RPC_ERR_BUFFER_TOO_SMALL)
		who.resize(n);
	const bool known = rc == FZN_RPC_OK;
	const QString name = QString::fromUtf8(audience);

	m_checks_box->setVisible(known);
	if (!known || fzn_gui_sibling_list(&m_rpc->c, hosts) != FZN_RPC_OK)
		hosts->count = 0;
	{
		const QSignalBlocker quiet(m_checks);
		qtkit_keep_place kept(m_checks, 0, ROLE_PRINT);
		const auto add = [this](const QString &device, const uint8_t *key, int how) {
			auto *item = new QListWidgetItem(
			        (how == FZN_RPC_LOGIN_AWAY     ? tr("%1 -- checks passwords, but is away")
			         : how == FZN_RPC_LOGIN_WAITING ? tr("%1 -- is being given the passwords")
			         : how == FZN_RPC_LOGIN_UNMET  ? tr("%1 -- checks passwords, not met yet")
			         : how                         ? tr("%1 -- checks passwords")
			                                       : tr("%1 -- does not"))
			                .arg(device),
			        m_checks);
			item->setData(ROLE_PRINT, QByteArray((const char *)key, 32));
			item->setData(ROLE_DEVICE, device);
			item->setData(ROLE_CHECKS, how != 0);
		};

		m_checks->clear();
		for (i = 0; i < n; i++) {
			there += who[i].how == FZN_RPC_LOGIN_HERE || who[i].how == FZN_RPC_LOGIN_ANSWERS;
			if (who[i].how == FZN_RPC_LOGIN_HERE)
				add(tr("This device"), who[i].host, who[i].how);
		}
		for (j = 0; j < hosts->count; j++) {
			const fzn_rpc_sibling_entry_t *h = &hosts->entries[j];
			int how = 0;

			if (h->unlinked)
				continue;
			for (i = 0; i < n; i++)
				if (!memcmp(who[i].host, h->host_pubkey, 32))
					how = who[i].how;
			add(h->name_len ? QString::fromUtf8(h->name, (int)h->name_len)
			                : QString::fromLatin1(QByteArray((const char *)h->host_pubkey, 8).toHex()),
			    h->host_pubkey, how);
		}
	}
	m_let_check->setVisible(m_checks->count() > (int)n);
	{
		QListWidgetItem *item = m_checks->currentItem();

		m_let_check->setEnabled(item && item->isSelected() && !item->data(ROLE_CHECKS).toBool());
	}
	m_checks_note->setText(!there   ? tr("None of them can be reached now, so nobody gets into %1 by a password.").arg(name)
	                       : n == 1 ? tr("Only one does. While it is off, nobody gets into %1 by a password.").arg(name)
	                                : QString());
	m_checks_note->setVisible(!m_checks_note->text().isEmpty());
	delete hosts;
}

void fzn_logins_view::choose_checker(int row) { m_checks->setCurrentRow(row); }

bool fzn_logins_view::let_check()
{
	QListWidgetItem *item = m_checks->currentItem();
	const QByteArray audience = audience_of(m_audience).toUtf8();
	const QString name = QString::fromUtf8(audience);

	if (!item || item->data(ROLE_CHECKS).toBool()) {
		m_status->setText(tr("Choose a device that does not check passwords yet."));
		return false;
	}
	const QString device = item->data(ROLE_DEVICE).toString();
	const QByteArray key = item->data(ROLE_PRINT).toByteArray();
	if (!m_again.confirmed(QStringLiteral("check ") + name + QLatin1Char(' ') + QString::fromLatin1(key.toHex()))) {
		m_status->setText(tr("Press it again: %1 will keep what it takes to check passwords for %2. Choose a "
		                     "device that is always on and stays where it is.")
		                          .arg(device, name));
		return false;
	}
	if (fzn_rpc_login_grant(&m_rpc->c, audience.constData(), (const uint8_t *)key.constData(), 1) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	refresh();
	m_status->setText(tr("%1 will check passwords for %2 in a moment.").arg(device, name));
	return true;
}

QStringList fzn_logins_view::checkers() const
{
	QStringList out;

	for (int i = 0; i < m_checks->count(); i++)
		out << m_checks->item(i)->text();
	return out;
}

QString fzn_logins_view::checkers_note() const { return m_checks_note->text(); }

bool fzn_logins_view::turn_older()
{
	const QByteArray audience = audience_of(m_audience).toUtf8();
	const QString name = QString::fromUtf8(audience);
	const bool take = !m_older_taken;

	if (!m_again.confirmed(QStringLiteral("older ") + name + (take ? QStringLiteral(" in") : QStringLiteral(" out")))) {
		m_status->setText(take ? tr("Some older phones and VPNs can prove a password only by MSCHAPv2. For "
		                            "them, the devices of yours that check logins must keep each password "
		                            "for %1 in a form that would let in whoever stole it. Press again to "
		                            "let them in.")
		                                 .arg(name)
		                       : tr("Press again: devices that know only MSCHAPv2 will no longer get into %1, "
		                            "and what was kept for them is thrown away.")
		                                 .arg(name));
		return false;
	}
	if (fzn_rpc_login_form_set(&m_rpc->c, audience.constData(), "mschap", take) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	refresh();
	m_status->setText(take ? tr("Older devices may log in to %1. A password set before now has to be set once "
	                            "more before it works on one.")
	                                 .arg(name)
	                       : tr("Older devices may no longer log in to %1.").arg(name));
	return true;
}

bool fzn_logins_view::try_login()
{
	const QString principal = who();
	const QByteArray audience = audience_of(m_audience).toUtf8(), p = principal.toUtf8();
	QByteArray pw = m_password->text().toUtf8();
	char why[128];
	int admit = 0;

	if (principal.isEmpty() || pw.isEmpty()) {
		m_status->setText(tr("Say who, and the password to try."));
		return false;
	}
	const int rc = fzn_rpc_login_ask(&m_rpc->c, audience.constData(), p.constData(), pw.constData(),
	                                 &admit, why, sizeof why);
	pw.fill('\0');
	if (rc != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	if (admit < 0) {
		m_status->setText(tr("%1 was not tried: %2.").arg(shown_name(principal), QString::fromUtf8(why)));
		return false;
	}
	m_status->setText(admit ? tr("%1 would be let in.").arg(shown_name(principal))
	                        : tr("%1 would be refused: %2.").arg(shown_name(principal), QString::fromUtf8(why)));
	return admit != 0;
}

QStringList fzn_logins_view::rows() const
{
	QStringList out;

	for (int i = 0; i < m_list->count(); i++)
		out << m_list->item(i)->text();
	return out;
}

QString fzn_logins_view::status() const { return m_status->text(); }
