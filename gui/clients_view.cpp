/* See clients_view.h. */
#include "clients_view.h"
#include "answer_near.h"
#include "phone_layout.h"
#include "plain_label.h"
#include "rpc_ask.h"
#include "tab_as_read.h"

extern "C" {
#include "../node/client.h"
}

#include <QFile>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QVBoxLayout>

#include <string.h>

/* A list beside a program is a few lines: one far past that is no list. */
#define LIST_FILE_MAX 4096

/* WHAT A LIST LETS, in this person's words: each procedure and how far. */
static QString lets(const fzn_client_list_t &l)
{
	QStringList each;
	for (size_t i = 0; i < l.count; i++) {
		const QString name = QString::fromUtf8(l.calls[i].name);
		switch (l.calls[i].level) {
		case FZN_RULE_LOOK:
			each << fzn_clients_view::tr("look at %1").arg(name);
			break;
		case FZN_RULE_MANAGE:
			each << fzn_clients_view::tr("manage %1").arg(name);
			break;
		default:
			each << fzn_clients_view::tr("use %1").arg(name);
		}
	}
	return each.isEmpty() ? fzn_clients_view::tr("nothing") : each.join(QStringLiteral(", "));
}

fzn_clients_view::fzn_clients_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc)
{
	fzn_phone_layout_watch(this);
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	auto *title = fzn_plain_sentence(tr("Apps that use this device"), this);
	QFont bold = title->font();
	bold.setBold(true);
	title->setFont(bold);
	auto *note = fzn_plain_label(tr("An app let in here keeps nothing of yours and does what its list says, and no more. It "
	                                "works while this device is on."),
	                             this);
	note->setWordWrap(true);
	m_none = fzn_plain_sentence(tr("No app uses this device."), this);
	m_apps = new QListWidget(this);
	m_apps->setAccessibleName(tr("Apps let in here"));
	m_apps->setMaximumHeight(6 * m_apps->fontMetrics().lineSpacing() + 12);
	m_let_go = new QPushButton(tr("Let it go"), this);
	m_code = new QLineEdit(this);
	m_code->setPlaceholderText(tr("The code the app shows"));
	m_code->setAccessibleName(tr("The app's code"));
	m_list = new QLineEdit(this);
	m_list->setReadOnly(true);
	m_list->setPlaceholderText(tr("The list beside the app"));
	m_list->setAccessibleName(tr("The app's list"));
	m_choose = new QPushButton(tr("Choose its list..."), this);
	m_asks = fzn_plain_label(this);
	m_asks->setWordWrap(true);
	m_let_in = new QPushButton(tr("Let it in"), this);
	m_card = new QLineEdit(this);
	m_card->setReadOnly(true);
	m_card->setAccessibleName(tr("The card to give the app"));
	m_card->hide();
	m_card_given = new QPushButton(tr("I have given it the card"), this);
	m_card_given->hide();
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);

	auto *gone = new QHBoxLayout;
	gone->addWidget(m_let_go);
	gone->addStretch(1);
	auto *list = new QHBoxLayout;
	list->addWidget(m_list, 1);
	list->addWidget(m_choose);
	auto *in = new QHBoxLayout;
	in->addWidget(m_let_in);
	in->addStretch(1);
	auto *col = new QVBoxLayout(this);
	col->setContentsMargins(0, 0, 0, 0); /* qtty-allow: none at all, in pixels or cells */
	col->addWidget(title);
	col->addWidget(note);
	col->addWidget(m_none);
	col->addWidget(m_apps);
	col->addLayout(gone);
	col->addWidget(m_code);
	col->addLayout(list);
	col->addWidget(m_asks);
	col->addLayout(in);
	col->addWidget(m_card);
	col->addWidget(m_card_given, 0, Qt::AlignLeft);
	col->addWidget(m_status);

	connect(m_choose, &QPushButton::clicked, [this]() {
		const QString path = QFileDialog::getOpenFileName(this, tr("The app's list"));
		if (!path.isEmpty())
			set_list_file(path);
	});
	connect(m_let_in, &QPushButton::clicked, [this]() { let_in(); });
	connect(m_let_go, &QPushButton::clicked, [this]() { let_go(); });
	connect(m_card_given, &QPushButton::clicked, [this]() { card_given(); });
	connect(m_apps, &QListWidget::itemSelectionChanged, [this]() { m_let_go->setEnabled(!m_apps->selectedItems().isEmpty()); });
	connect(m_code, &QLineEdit::textChanged, [this]() { m_let_in->setEnabled(!m_code->text().trimmed().isEmpty() && !m_list_text.isEmpty()); });
	fzn_answer_near(this, m_status);
	m_let_go->setEnabled(false);
	m_let_in->setEnabled(false);
	fzn_tab_as_read(this);
}

fzn_clients_view::~fzn_clients_view() { delete m_rpc; }

bool fzn_clients_view::refresh()
{
	std::vector<fzn_rpc_client_t> rows;

	if (fzn_gui_every(rows, [this](fzn_rpc_client_t *at, size_t room, size_t *n) {
		    return fzn_rpc_client_list(&m_rpc->c, at, room, n);
	    }) != FZN_RPC_OK)
		return m_rpc->c.answered;
	m_apps->clear();
	m_keys.clear();
	for (size_t i = 0; i < rows.size(); i++) {
		fzn_client_list_t l;
		if (fzn_client_list_read(rows[i].list, strlen(rows[i].list), &l))
			continue;
		m_apps->addItem(tr("%1, which may %2").arg(QString::fromUtf8(l.name), lets(l)));
		m_keys << QString::fromLatin1(rows[i].key);
	}
	/* NONE CHOSEN until a person chooses: a list filled has its first row current by itself,
	 * and one press would have let it go. */
	m_apps->setCurrentRow(-1);
	m_none->setVisible(m_keys.isEmpty());
	m_apps->setVisible(!m_keys.isEmpty());
	m_let_go->setVisible(!m_keys.isEmpty());
	m_let_go->setEnabled(!m_apps->selectedItems().isEmpty());
	return true;
}

void fzn_clients_view::set_code(const QString &code) { m_code->setText(code.trimmed()); }

void fzn_clients_view::set_list_file(const QString &path)
{
	m_list->setText(path);
	read_list();
}

/* THE LIST READ AS IT IS CHOSEN, and said, so nobody lets in what they have not read. */
void fzn_clients_view::read_list()
{
	QFile f(m_list->text());
	fzn_client_list_t l;
	QByteArray bytes;

	m_list_text.clear();
	m_asks->clear();
	if (!f.open(QIODevice::ReadOnly) || (bytes = f.read(LIST_FILE_MAX + 1)).size() > LIST_FILE_MAX) {
		m_asks->setText(tr("That file is no app's list."));
	} else if (const char *why = fzn_client_list_read(bytes.constData(), (size_t)bytes.size(), &l)) {
		m_asks->setText(tr("That list does not read: %1.").arg(QString::fromUtf8(why)));
	} else {
		m_list_text = QString::fromUtf8(bytes);
		m_asks->setText(tr("%1 asks to %2.").arg(QString::fromUtf8(l.name), lets(l)));
	}
	m_let_in->setEnabled(!m_code->text().trimmed().isEmpty() && !m_list_text.isEmpty());
}

bool fzn_clients_view::let_in()
{
	const QByteArray code = m_code->text().trimmed().toLatin1(), list = m_list_text.toUtf8();
	char card[1024];

	if (code.isEmpty() || list.isEmpty()) {
		m_status->setText(tr("Type the app's code and choose its list first."));
		return false;
	}
	/* THE CARD SHOWN IS KEPT, sec 2028: shown once and kept by nothing, it went
	 * with the next app let in, given or not. */
	if (!m_card->isHidden()) {
		m_status->setText(tr("The card above is not given yet: give it to its app and press \"%1\", then let the next one in.")
		                          .arg(m_card_given->text()));
		return false;
	}
	const QStringList before = m_keys;
	if (fzn_rpc_client_add(&m_rpc->c, code.constData(), list.constData(), (size_t)list.size(), card, sizeof card) != FZN_RPC_OK) {
		const bool silent = fzn_gui_rpc_unanswered(m_rpc);
		const QString why = QString::fromUtf8(m_rpc->c.error[0] ? m_rpc->c.error : fzn_gui_rpc_silent(m_rpc));

		/* NOT ANSWERED FOR, sec 2028: the node may have let it in, and its card,
		 * which it answers once, reached nobody. Read again to see. */
		if (silent && refresh()) {
			for (int i = 0; i < m_keys.size(); i++) {
				if (before.contains(m_keys.at(i)))
					continue;
				m_apps->setCurrentRow(i);
				m_apps->item(i)->setSelected(true);
				m_status->setText(tr("The node did not answer, and lets %1 in now: its card reached nobody, so the app "
				                     "cannot use it. Let it go (it is chosen), then let it in again with a new code from "
				                     "the app.")
				                          .arg(m_apps->item(i)->text().section(QLatin1Char(','), 0, 0)));
				return false;
			}
			m_status->setText(tr("Not let in: the node did not answer, and lists no new app. Try again."));
			return false;
		}
		m_status->setText(silent ? tr("Not let in, or not said: the node did not answer. Look again when it does; an app "
		                              "let in with no card is let go and let in again.")
		                         : tr("Not let in: %1").arg(why));
		return false;
	}
	m_card->setText(QString::fromLatin1(card));
	m_card->show();
	m_card->selectAll();
	m_card_given->show();
	m_code->clear();
	m_status->setText(tr("Let in. Give the app the card above: it takes it once, and is then this device's. It is "
	                     "shown only now, so it stays until you say it is given."));
	(void)refresh();
	return true;
}

void fzn_clients_view::card_given()
{
	m_card->clear();
	m_card->hide();
	m_card_given->hide();
	m_status->setText(tr("The card is the app's now, and nowhere else."));
}

void fzn_clients_view::choose(int app) { m_apps->setCurrentRow(app); }

bool fzn_clients_view::let_go()
{
	const int i = m_apps->currentRow();

	/* CHOSEN, AND SEEN TO BE: a row current with nothing drawn as chosen is none. */
	if (i < 0 || i >= m_keys.size() || !m_apps->item(i)->isSelected()) {
		m_status->setText(tr("Choose the app to let go first."));
		return false;
	}
	const QString said = m_apps->item(i)->text();
	if (fzn_rpc_client_remove(&m_rpc->c, m_keys[i].toLatin1().constData()) != FZN_RPC_OK) {
		m_status->setText(tr("Not let go: %1").arg(QString::fromUtf8(m_rpc->c.error[0] ? m_rpc->c.error : fzn_gui_rpc_silent(m_rpc))));
		return false;
	}
	m_status->setText(tr("Let go: %1. It does nothing here any more.").arg(said.section(QLatin1Char(','), 0, 0)));
	(void)refresh();
	return true;
}

QStringList fzn_clients_view::apps() const
{
	QStringList out;
	for (int i = 0; i < m_apps->count(); i++)
		out << m_apps->item(i)->text();
	return out;
}

QString fzn_clients_view::asks() const { return m_list_text.isEmpty() ? QString() : m_asks->text(); }
QString fzn_clients_view::card() const { return m_card->isHidden() ? QString() : m_card->text(); }
QString fzn_clients_view::status() const { return m_status->text(); }
