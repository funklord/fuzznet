/* See connect_view.h. */

#include "connect_view.h"
#include "combo.h"
#include "phone_layout.h"
#include "plain_label.h"
#include "rpc_ask.h"

extern "C" {
#include "../hex/hex.h"
}

#include <QComboBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QSignalBlocker>
#include <QVBoxLayout>

#include <string.h>

/* THIS MACHINE'S NODE, and the one chosen through it. */
struct fzn_connect_target {
	fzn_notebook_view_ask_t ask;
	void *ask_ctx;
	fzn_gui_rpc here, there;
	fzn_rpc_at_t at;
	bool remote;
};

fzn_connect_view::fzn_connect_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_target(new fzn_connect_target)
{
	fzn_phone_layout_watch(this);
	m_target->ask = ask;
	m_target->ask_ctx = ask_ctx;
	m_target->remote = false;
	fzn_gui_rpc_init(&m_target->here, ask, ask_ctx);
	m_machines = new fzn_combo_box(this);
	m_machines->setAccessibleName(tr("The machine this window configures"));
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);
	m_let = new QPushButton(tr("Let my other devices configure it"), this);
	m_let->hide();
	auto *row = new QHBoxLayout;
	row->addWidget(m_machines);
	row->addWidget(m_status, 1);
	auto *col = new QVBoxLayout(this);
	col->addLayout(row);
	col->addWidget(m_let);
	connect(m_machines, qOverload<int>(&QComboBox::activated),
	        [this](int i) { choose(m_machines->itemData(i).toString()); });
	connect(m_let, &QPushButton::clicked, [this]() { let_it(); });
	refresh();
}

fzn_connect_view::~fzn_connect_view() { delete m_target; }

void *fzn_connect_view::ask_ctx() const { return m_target; }

size_t fzn_connect_view::ask(void *ctx, const char *line, char *reply, size_t reply_cap)
{
	auto *t = static_cast<fzn_connect_target *>(ctx);
	const char *space = strchr(line, ' ');
	size_t len = 0;

	if (!t->remote)
		return t->ask(t->ask_ctx, line, reply, reply_cap);
	const QByteArray verb(line, space ? (int)(space - line) : (int)strlen(line));
	QByteArray arg(space ? space + 1 : "");
	while (arg.endsWith('\n'))
		arg.chop(1);
	if (reply_cap < 2
	    || t->there.c.answer(t->there.c.answer_ctx, verb.constData(), arg.constData(), (size_t)arg.size(),
	                         (uint8_t *)reply, reply_cap - 1, &len) != FZN_RPC_OK)
		return 0;
	reply[len++] = '\n';
	return len;
}

void fzn_connect_view::refresh()
{
	const QString was = chosen();
	fzn_gui_siblings all;
	{
		const QSignalBlocker quiet(m_machines);

		m_machines->clear();
		m_machines->addItem(tr("This machine"), QString());
		if (fzn_gui_sibling_list(&m_target->here.c, &all) == FZN_RPC_OK)
			for (const fzn_rpc_sibling_entry_t &e : all.entries) {
				char hex[65];

				fzn_hex_encode(e.host_pubkey, 32, hex);
				const QString key = QString::fromLatin1(hex), name = QString::fromUtf8(e.name, (int)e.name_len);
				/* ONE WITH NO NAME is listed by its key's first digits. */
				m_machines->addItem(name.isEmpty() || key.startsWith(name) ? tr("a device %1").arg(key.left(8)) : name,
				                    key);
			}
		/* ONE NO LONGER LISTED is still the one chosen, and named. */
		if (!was.isEmpty() && m_machines->findData(was) < 0)
			m_machines->addItem(tr("a device %1").arg(was.left(8)), was);
		m_machines->setCurrentIndex(qMax(0, m_machines->findData(was)));
	}
	look();
}

bool fzn_connect_view::choose(const QString &peer)
{
	const bool moved = peer != chosen();

	if (peer.isEmpty())
		m_target->remote = false;
	else if (fzn_rpc_init_at(&m_target->there.c, &m_target->at, &m_target->here.c, peer.toLatin1().constData())
	         == FZN_RPC_OK)
		m_target->remote = true;
	else
		return false;
	{
		const QSignalBlocker quiet(m_machines);

		m_machines->setCurrentIndex(qMax(0, m_machines->findData(peer)));
	}
	look();
	if (moved && m_changed)
		m_changed();
	return m_answering;
}

QString fzn_connect_view::chosen() const
{
	return m_target->remote ? QString::fromLatin1(m_target->at.host) : QString();
}

/* ASKED WHO IT IS, which any node answers its user: the answer, silence and a
 * refusal each said as itself. */
void fzn_connect_view::look()
{
	fzn_rpc_t *c = m_target->remote ? &m_target->there.c : &m_target->here.c;
	const char *rest = nullptr;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "get", "identity", 8, &rest, &rest_len);
	const QString name = m_machines->currentText();

	m_answering = rc == FZN_RPC_OK;
	m_refused = !m_answering && m_target->remote && rc == FZN_RPC_ERR_NOT_AUTHORIZED;
	if (m_answering)
		m_status->setText(m_target->remote ? tr("Configuring %1.").arg(name) : tr("Configuring this machine."));
	else if (m_refused)
		m_status->setText(tr("%1 takes no changes from your other devices.").arg(name));
	else if (m_target->remote && c->answered)
		m_status->setText(tr("%1 is not reached: %2").arg(name, QString::fromUtf8(c->error)));
	else
		m_status->setText(tr("This machine's node did not answer."));
	m_let->setVisible(m_refused);
}

bool fzn_connect_view::let_it()
{
	if (!m_target->remote)
		return false;
	const QByteArray arg = QByteArray("setting host=") + m_target->at.host + " remote/admin on";
	const char *rest = nullptr;
	size_t rest_len = 0;

	if (fzn_rpc_node(&m_target->here.c, "set", arg.constData(), (size_t)arg.size(), &rest, &rest_len) != FZN_RPC_OK) {
		m_status->setText(tr("Not allowed: %1").arg(QString::fromUtf8(m_target->here.c.error)));
		return false;
	}
	m_status->setText(tr("%1 is told, and takes it up within a minute. Choose it again then.")
	                          .arg(m_machines->currentText()));
	m_let->hide();
	return true;
}

bool fzn_connect_view::answering() const { return m_answering; }
void fzn_connect_view::on_changed(std::function<void()> changed) { m_changed = std::move(changed); }
QString fzn_connect_view::status() const { return m_status->text(); }
bool fzn_connect_view::offers_to_let() const { return !m_let->isHidden(); }
