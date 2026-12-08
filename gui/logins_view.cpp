/* Who may log in, as a widget: gui/logins_view.h, sec 1737. */
#include "logins_view.h"
#include "answer_near.h"
#include "keep_place.h"
#include "plain_label.h"
#include "choose_accessible.h"

#include "rpc_ask.h"

#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QSignalBlocker>
#include <QVBoxLayout>

#include <stdlib.h>

/* The most logins shown: a household's guests, an office's people. */
#define LOGINS_MAX 1024u

/* A ROW'S ITEM carries its principal and attributes as the node listed
 * them, so a change writes back exactly those bytes. */
#define ROLE_PRINCIPAL (Qt::UserRole)
#define ROLE_ATTRIBUTES (Qt::UserRole + 1)

static QString failed_words(const fzn_gui_rpc *r)
{
	return QString::fromUtf8(fzn_gui_rpc_silent(r));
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

	m_save = new QPushButton(tr("Save"), this);
	m_save->setAccessibleName(tr("Save the login"));
	m_remove = new QPushButton(tr("Remove"), this);
	m_remove->setAccessibleName(tr("Remove the chosen login"));
	m_try = new QPushButton(tr("Try"), this);
	m_try->setAccessibleName(tr("Try the login with its password"));
	m_refresh = new QPushButton(tr("Refresh"), this);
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
	col->addWidget(who_label);
	col->addWidget(m_who);
	col->addWidget(attr_label);
	col->addWidget(m_attributes);
	col->addWidget(pw_label);
	col->addWidget(m_password);
	col->addLayout(acts);
	col->addWidget(m_status);

	connect(m_list, &QListWidget::currentRowChanged, [this](int row) { choose(row); });
	fzn_choose_on_accessible_select(m_list, nullptr);
	connect(m_audience, &QLineEdit::editingFinished, [this]() {
		fzn_keep_answer::drop(m_status);
		refresh();
	});
	connect(m_save, &QPushButton::clicked, [this]() { save(); });
	connect(m_remove, &QPushButton::clicked, [this]() { remove(); });
	connect(m_try, &QPushButton::clicked, [this]() { try_login(); });
	connect(m_refresh, &QPushButton::clicked, [this]() { refresh(); });
	m_remove->setEnabled(false);
	/* AN ACT's ANSWER UNDER THE ACT, sec 1731. */
	fzn_answer_near(this, m_status);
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
		fzn_keep_place kept(m_list, 0, ROLE_PRINCIPAL);

		m_list->clear();
		for (i = 0; i < count; i++) {
			const QString p = QString::fromUtf8(rows[i].principal);
			const QString a = QString::fromUtf8(rows[i].attributes);
			auto *item = new QListWidgetItem(a.isEmpty() ? p : QStringLiteral("%1 -- %2").arg(p, a),
			                                 m_list);
			item->setData(ROLE_PRINCIPAL, p);
			item->setData(ROLE_ATTRIBUTES, a);
		}
	}
	free(rows);
	m_remove->setEnabled(m_list->currentItem() && m_list->currentItem()->isSelected());
	m_status->setText(count ? QString() : tr("Nobody may log in to %1 yet.")
	                                              .arg(QString::fromUtf8(audience)));
	answer.restore();
	return true;
}

void fzn_logins_view::set_audience(const QString &audience)
{
	m_audience->setText(audience);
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
	m_who->setText(item->data(ROLE_PRINCIPAL).toString());
	m_attributes->setText(item->data(ROLE_ATTRIBUTES).toString());
	m_password->clear();
}

void fzn_logins_view::fill(const QString &who, const QString &attributes, const QString &password)
{
	m_who->setText(who);
	m_attributes->setText(attributes);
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

bool fzn_logins_view::save()
{
	const QString principal = who();
	const QByteArray audience = audience_of(m_audience).toUtf8(), p = principal.toUtf8(),
	                 a = m_attributes->text().trimmed().toUtf8();
	QByteArray pw = m_password->text().toUtf8();

	if (principal.isEmpty()) {
		m_status->setText(tr("Say who may log in first."));
		return false;
	}
	if (fzn_rpc_login_set(&m_rpc->c, audience.constData(), p.constData(), a.constData()) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		pw.fill('\0');
		return false;
	}
	if (!pw.isEmpty()) {
		const int rc = fzn_rpc_login_password(&m_rpc->c, p.constData(), pw.constData());

		pw.fill('\0');
		m_password->clear();
		if (rc != FZN_RPC_OK) {
			refresh();
			m_status->setText(tr("%1 may log in, but the password was not kept: %2")
			                          .arg(principal, failed_words(m_rpc)));
			return false;
		}
	}
	refresh();
	m_status->setText(tr("%1 may log in to %2.").arg(principal, QString::fromUtf8(audience)));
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
	if (fzn_rpc_login_remove(&m_rpc->c, audience.constData(), p.constData()) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	m_list->setCurrentRow(-1);
	m_who->clear();
	m_attributes->clear();
	refresh();
	m_status->setText(tr("%1 may no longer log in to %2.").arg(principal, QString::fromUtf8(audience)));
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
	m_status->setText(admit ? tr("%1 would be let in.").arg(principal)
	                        : tr("%1 would be refused: %2.").arg(principal, QString::fromUtf8(why)));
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
