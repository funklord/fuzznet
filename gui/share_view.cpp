/* What another program shares, sent to a conversation: share_view.h,
 * fuzznet sec 1257. */
#include "share_view.h"
#include "plain_label.h"
#include "choose_accessible.h"
#include "notice_line.h"
#include "rpc_ask.h"
#include "size_words.h"
#include "staged_file.h"

#include <QByteArray>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QVBoxLayout>

#include <utility>

#include <string.h>

static QString failed_words(const fzn_gui_rpc *r) { return QString::fromUtf8(fzn_gui_rpc_silent(r)); }

fzn_share_view::fzn_share_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc)
{
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	m_what = fzn_plain_label(this);
	m_what->setWordWrap(true);
	m_text = new QLineEdit(this);
	m_text->setAccessibleName(tr("The words to send"));
	m_filter = new QLineEdit(this);
	m_filter->setPlaceholderText(tr("Find a person or a group"));
	m_filter->setAccessibleName(tr("Find a conversation"));
	m_list = new QListWidget(this);
	m_list->setAccessibleName(tr("Send to"));
	m_send = new QPushButton(tr("Send"), this);
	/* DON'T SEND, sec 1573: the host told, to drop its copies. */
	m_decline = new QPushButton(tr("Don't send"), this);
	m_notice = new fzn_notice_line(this);

	auto *col = new QVBoxLayout(this);
	col->addWidget(m_what);
	col->addWidget(m_text);
	col->addWidget(m_filter);
	col->addWidget(m_list, 1);
	col->addWidget(m_notice);
	{
		auto *acts = new QHBoxLayout;
		acts->addWidget(m_send);
		acts->addWidget(m_decline);
		col->addLayout(acts);
	}
	connect(m_filter, &QLineEdit::textChanged, [this](const QString &w) { set_filter(w); });
	connect(m_list, &QListWidget::currentRowChanged, [this](int r) { choose(r); });
	/* A SCREEN READER CHOOSES TOO, sec 1423: its double tap only selects. */
	fzn_choose_on_accessible_select(m_list, nullptr);
	connect(m_list, &QListWidget::itemActivated, [this](QListWidgetItem *) { (void)send(); });
	connect(m_send, &QPushButton::clicked, [this]() { (void)send(); });
	connect(m_decline, &QPushButton::clicked, [this]() { decline(); });
	connect(m_text, &QLineEdit::textChanged, [this]() { choose(m_list->currentRow()); });
	m_text->hide();
	m_send->setEnabled(false);
	m_decline->setEnabled(false);
	m_what->setText(tr("Nothing has been shared."));
}

fzn_share_view::~fzn_share_view() { delete m_rpc; }

bool fzn_share_view::set_file(const QString &path) { return set_files(QStringList(path)); }

bool fzn_share_view::set_files(const QStringList &paths)
{
	QStringList refused;

	m_files.clear();
	for (const QString &path : paths) {
		/* A PHONE'S PICKED FILE (sec 1566), a content:// URI: no QFileInfo
		 * file, but one this app can open, and staged for the node at send. */
		QFile probe(path);
		const bool readable = fzn_picked_uri(path) ? probe.open(QIODevice::ReadOnly) : QFileInfo(path).isFile();
		if (path.isEmpty())
			continue;
		if (readable)
			m_files << path;
		else
			refused << path;
	}
	say_shared();
	if (!refused.isEmpty())
		m_notice->say(refused.size() == 1 ? tr("%1 is not a file this can send.").arg(refused.first())
		                                  : tr("%n of them are not files this can send.", nullptr, (int)refused.size()));
	else
		m_notice->clear();
	return !m_files.isEmpty();
}

bool fzn_share_view::set_text(const QString &text)
{
	m_text->setText(text);
	m_text->setVisible(!text.isEmpty() || !m_text->text().isEmpty());
	m_notice->clear();
	say_shared();
	return !text.trimmed().isEmpty();
}

bool fzn_share_view::holding() const { return !m_files.isEmpty() || !m_text->text().trimmed().isEmpty(); }

/* WHAT IS HELD, SAID: one file by its name and size, several by how many
 * and their size together, and whether words go with them. */
void fzn_share_view::say_shared()
{
	uint64_t bytes = 0;

	for (const QString &path : m_files) {
		QFile f(path);
		bytes += (uint64_t)(fzn_picked_uri(path) && f.open(QIODevice::ReadOnly) ? f.size() : QFileInfo(path).size());
	}
	const bool words = !m_text->text().trimmed().isEmpty();
	if (m_files.isEmpty())
		m_what->setText(words ? tr("Send these words to:") : tr("Nothing has been shared."));
	else if (m_files.size() == 1)
		m_what->setText((words ? tr("Send %1, %2, and these words, to:") : tr("Send %1, %2, to:"))
		                        .arg(fzn_picked_name(m_files.first()), fzn_size_words(bytes)));
	else
		m_what->setText((words ? tr("Send %1 files, %2, and these words, to:") : tr("Send %1 files, %2, to:"))
		                        .arg(m_files.size())
		                        .arg(fzn_size_words(bytes)));
	m_decline->setEnabled(holding());
	choose(m_list->currentRow());
}

/* NOTHING HELD after: Send off, so a second press or activation sends
 * nothing again (sec 1573). */
void fzn_share_view::let_go()
{
	m_files.clear();
	m_text->clear();
	m_text->hide();
	say_shared();
}

void fzn_share_view::decline()
{
	if (!holding())
		return;
	let_go();
	m_notice->say(tr("Not sent."));
	if (m_declined)
		m_declined();
}

/* EVERY CONVERSATION THIS USER HAS: contacts by their names, then groups
 * as `@NAME`, each list as the node gives it. */
bool fzn_share_view::refresh()
{
	auto *peers = new fzn_rpc_peer_list_resp_t;
	auto *groups = new fzn_rpc_group_list_resp_t;
	bool ok = true;

	memset(peers, 0, sizeof(*peers));
	memset(groups, 0, sizeof(*groups));
	m_all.clear();
	if (fzn_rpc_peer_list(&m_rpc->c, peers) == FZN_RPC_OK) {
		for (size_t i = 0; i < peers->count; i++)
			/* ACTIVE CONTACTS ONLY (sec 1566): one suspended, removed or
			 * retired is served nothing, so a line to it goes nowhere. */
			if (peers->entries[i].state == FZN_RPC_CONTACT_ACTIVE)
				m_all << QString::fromUtf8(peers->entries[i].name, (int)peers->entries[i].name_len);
	} else {
		m_notice->say(failed_words(m_rpc));
		ok = false;
	}
	/* A NODE KEEPING NO GROUPS still has its contacts. */
	if (ok && fzn_rpc_group_list(&m_rpc->c, groups) == FZN_RPC_OK)
		for (size_t i = 0; i < groups->count; i++)
			m_all << QLatin1Char('@') + QString::fromUtf8(groups->entries[i].name, (int)groups->entries[i].name_len);
	fzn_rpc_peer_list_release(peers);
	fzn_rpc_group_list_release(groups);
	delete peers;
	delete groups;
	fill();
	return ok;
}

/* THE LIST AGAIN, narrowed by the filter, the conversation chosen kept. */
void fzn_share_view::fill()
{
	const QString was = chosen(), words = m_filter->text().trimmed();

	m_list->clear();
	for (const QString &name : m_all)
		if (words.isEmpty() || name.contains(words, Qt::CaseInsensitive))
			m_list->addItem(name);
	for (int i = 0; i < m_list->count(); i++)
		if (m_list->item(i)->text() == was)
			m_list->setCurrentRow(i);
	choose(m_list->currentRow());
}

void fzn_share_view::set_filter(const QString &words)
{
	if (m_filter->text() != words)
		m_filter->setText(words); /* textChanged comes back here */
	else
		fill();
}

void fzn_share_view::choose(int row)
{
	if (row >= 0 && m_list->currentRow() != row && row < m_list->count())
		m_list->setCurrentRow(row);
	m_send->setEnabled(!chosen().isEmpty() && holding());
}

bool fzn_share_view::send()
{
	const QString to = chosen();
	const bool group = to.startsWith(QLatin1Char('@'));
	const QByteArray name = (group ? to.mid(1) : to).toUtf8();
	QStringList went, failed;
	QString why;

	if (to.isEmpty() || !holding())
		return false;
	/* EACH FILE STORED HERE, PRIVATE, and sent as a line, which grants it
	 * to the conversation -- the conversation's own Send a file. */
	for (const QString &file : m_files) {
		QTemporaryFile staged(fzn_staged_template("share"));
		const QByteArray at = fzn_stage_in(file, staged).toUtf8(), base = fzn_picked_name(file).toUtf8();
		fzn_rpc_blob_add_resp_t stored;

		if (at.isEmpty()) {
			failed << file;
			why = tr("%1 could not be read.").arg(QString::fromUtf8(base));
			continue;
		}
		if (fzn_rpc_blob_add(&m_rpc->c, at.constData(), (size_t)at.size(), FZN_RPC_BLOB_TIER_PRIVATE, &stored)
		            != FZN_RPC_OK
		    || fzn_rpc_message_attach(&m_rpc->c, name.constData(), (size_t)name.size(), group ? 1 : 0, stored.root,
		                              base.constData(), (size_t)base.size())
		               != FZN_RPC_OK) {
			failed << file;
			why = failed_words(m_rpc);
			continue;
		}
		went << QString::fromUtf8(base);
	}
	/* THE WORDS AFTER THE FILES, as a browser's link follows its picture. */
	bool words_went = true;
	const QByteArray text = m_text->text().trimmed().isEmpty() ? QByteArray() : m_text->text().toUtf8();
	if (!text.isEmpty()
	    && (group ? fzn_rpc_group_send(&m_rpc->c, name.constData(), (size_t)name.size(), text.constData(),
	                                   (size_t)text.size())
	              : fzn_rpc_message_send(&m_rpc->c, name.constData(), (size_t)name.size(), text.constData(),
	                                     (size_t)text.size()))
	               != FZN_RPC_OK) {
		words_went = false;
		why = failed_words(m_rpc);
	}
	if (!failed.isEmpty() || !words_went) {
		/* WHAT DID NOT GO IS KEPT, to send again; what went is not. */
		m_files = failed;
		if (words_went) {
			m_text->clear();
			m_text->hide();
		}
		say_shared();
		QStringList kept;
		for (const QString &file : failed)
			kept << fzn_picked_name(file);
		if (!words_went)
			kept << tr("the words");
		m_notice->say(went.isEmpty() ? why
		                             : tr("Sent %1 to %2; %3 did not go: %4")
		                                       .arg(went.join(QStringLiteral(", ")), to,
		                                            kept.join(QStringLiteral(", ")), why));
		return false;
	}
	let_go();
	m_notice->say(went.isEmpty() ? tr("Sent to %1.").arg(to)
	                             : tr("Sent %1 to %2.").arg(went.join(QStringLiteral(", ")), to));
	if (m_sent)
		m_sent(to);
	return true;
}

void fzn_share_view::on_sent(std::function<void(const QString &to)> told) { m_sent = std::move(told); }

QString fzn_share_view::shared() const
{
	return m_files.isEmpty() ? m_text->text() : m_what->text();
}

QStringList fzn_share_view::listed() const
{
	QStringList out;
	for (int i = 0; i < m_list->count(); i++)
		out << m_list->item(i)->text();
	return out;
}

QString fzn_share_view::chosen() const
{
	return m_list->currentItem() ? m_list->currentItem()->text() : QString();
}

QString fzn_share_view::status() const { return m_notice->text(); }
