/* What another program shares, sent to a conversation: share_view.h,
 * fuzznet sec 1257. */
#include "share_view.h"
#include "conversation_name.h"
#include "file_steps.h"
#include <qtkit/qtkit_refill.h>
#include "line_pieces.h"
#include "long_work.h"

#include <memory>
#include "plain_label.h"
#include <qtkit/qtkit_sheet.h>
#include "notice_line.h"
#include "rpc_ask.h"
#include "size_words.h"
#include "staged_file.h"

/* A FINDER'S KEYS INTO ITS LIST, sec 1975. */
#include <qtkit/qtkit_list.h>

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
	m_work = new fzn_long_work(this);
	m_what = fzn_plain_label(this);
	m_what->setWordWrap(true);
	m_text = new QLineEdit(this);
	m_text->setAccessibleName(tr("The words to send"));
	m_filter = new QLineEdit(this);
	m_filter->setPlaceholderText(tr("Find a person or a group"));
	m_filter->setAccessibleName(tr("Find a conversation"));
	m_list = new QListWidget(this);
	m_list->setAccessibleName(tr("Send to"));
	m_refill = new qtkit_refill(m_list, [this]() { fill(); });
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
		acts->addStretch(1);
		col->addLayout(acts);
	}
	connect(m_filter, &QLineEdit::textChanged, [this](const QString &w) { set_filter(w); });
	connect(m_list, &QListWidget::currentRowChanged, [this](int r) { choose(r); });
	/* A SCREEN READER CHOOSES TOO, sec 1423: its double tap only selects. */
	qtkit_choose_by_screen_reader(m_list, nullptr);
	connect(m_list, &QListWidget::itemActivated, [this](QListWidgetItem *) { (void)send(); });
	qtkit_find_by_keys(m_filter, m_list, [this](const QModelIndex &at) {
		m_list->setCurrentRow(at.row());
		(void)send();
	});
	connect(m_send, &QPushButton::clicked, [this]() { (void)send(); });
	connect(m_decline, &QPushButton::clicked, [this]() { decline(); });
	connect(m_text, &QLineEdit::textChanged, [this]() { choose(m_list->currentRow()); });
	m_text->hide();
	m_send->setEnabled(false);
	m_decline->setEnabled(false);
	m_what->setText(tr("Nothing to send."));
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
		const bool readable = fzn_picked_uri(path) ? fzn_open_picked(probe, QIODevice::ReadOnly) : QFileInfo(path).isFile();
		if (path.isEmpty())
			continue;
		if (readable)
			m_files << path;
		else
			refused << path;
	}
	say_shared();
	if (!refused.isEmpty())
		m_notice->say(refused.size() == 1 ? tr("%1 is not a file this can send.").arg(fzn_picked_shown(refused.first()))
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
		bytes += (uint64_t)(fzn_picked_uri(path) && fzn_open_picked(f, QIODevice::ReadOnly) ? f.size() : QFileInfo(path).size());
	}
	const bool words = !m_text->text().trimmed().isEmpty();
	if (m_files.isEmpty())
		m_what->setText(words ? tr("Send these words to:") : tr("Nothing to send."));
	else if (m_files.size() == 1)
		m_what->setText((words ? tr("Send %1, %2, and these words, to:") : tr("Send %1, %2, to:"))
		                        .arg(qtkit_picked_name(m_files.first()), fzn_size_words(bytes)));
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
	m_read = ok;
	fill();
	return ok;
}

/* THE LIST AGAIN, narrowed by the filter, the conversation chosen kept.
 *
 * UNDER THE FINGER, sec 1989: a host refreshes on its own clock, and a
 * list cleared and filled at each poll was scrolled back and its rows
 * made anew under a person about to choose. So the rows are put back only
 * when they differ, the choice and the scroll kept by name when they do,
 * and nothing while a finger is down on the list: the refill waits for
 * it to be let go (fuzzypickles' "Send to", filled anew under a finger,
 * let go on another's name). */
void fzn_share_view::fill()
{
	const QString words = m_filter->text().trimmed();
	QStringList rows, now;

	/* A GROUP BY ITS NAME, said to be one, its `@NAME` kept beneath
	 * (fuzzypickles' Android walk, item 11). */
	for (const QString &to : m_all)
		if (words.isEmpty() || fzn_conversation_name(to).contains(words, Qt::CaseInsensitive)) {
			rows << to;
		}
	for (int i = 0; i < m_list->count(); i++)
		now << m_list->item(i)->data(Qt::UserRole).toString();
	if (rows != now) {
		if (m_refill && m_refill->held()) {
			m_refill->ask();
			return;
		}
		qtkit_keep_place place(m_list, 0, Qt::UserRole);
		m_list->clear();
		for (const QString &to : rows) {
			auto *item = new QListWidgetItem(fzn_conversation_name(to), m_list);
			item->setData(Qt::UserRole, to);
		}
		place.restore();
	}
	/* WHY THE LIST IS EMPTY, in the list (sec 2176): narrowed to nothing it
	 * was a blank rectangle. Not read, the notice says so. */
	qtkit_say_when_empty(m_list, !m_read         ? QString()
	                             : m_all.isEmpty() ? tr("No contacts or groups yet.")
	                                               : tr("No contact or group has that in its name."));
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

	if (to.isEmpty() || !holding())
		return false;
	if (m_work->running()) {
		m_notice->say(tr("Other work runs here; wait for it, or stop it."));
		return false;
	}
	/* EACH FILE STORED HERE, PRIVATE, and sent as a line, which grants it
	 * to the conversation -- the conversation's own Send a file -- taken a
	 * step at a time while the person goes on (sec 1710); then the words. */
	struct sending {
		QString to;
		QByteArray name;
		bool group = false;
		QStringList files, went, failed;
		QString words; /* as they stood when Send was pressed */
		QString why;
		int at = 0;
		std::unique_ptr<fzn_file_add_steps> taking;
	};
	auto st = std::make_shared<sending>();
	st->to = to;
	st->group = to.startsWith(QLatin1Char('@'));
	st->name = (st->group ? to.mid(1) : to).toUtf8();
	st->files = m_files;
	st->words = m_text->text();
	m_send->setEnabled(false);
	m_work->start(
	        [this, st]() {
		        if (st->at < st->files.size()) {
			        if (!st->taking)
				        st->taking.reset(new fzn_file_add_steps(&m_rpc->c, st->files[st->at], "share", true));
			        const int next = st->taking->step();
			        if (next != FZN_WORK_DONE) {
				        if (!st->taking->said().isEmpty())
					        m_notice->offer(st->taking->said(), tr("Stop sending"), [this]() { m_work->cancel(); });
				        return next;
			        }
			        const QByteArray base = st->taking->name().toUtf8();
			        if (!st->taking->ok()
			            || fzn_rpc_message_attach(&m_rpc->c, st->name.constData(), (size_t)st->name.size(),
			                                      st->group ? 1 : 0, st->taking->added().root, base.constData(),
			                                      (size_t)base.size())
			                       != FZN_RPC_OK) {
				        st->failed << st->files[st->at];
				        st->why = st->taking->ok() ? failed_words(m_rpc) : st->taking->why();
			        } else {
				        st->went << QString::fromUtf8(base);
			        }
			        st->taking.reset();
			        st->at++;
			        return (int)FZN_WORK_MORE;
		        }
		        sent(st->to, st->name, st->group, st->files, st->words, st->went, st->failed, st->why);
		        return (int)FZN_WORK_DONE;
	        },
	        [this, st]() {
		        if (st->taking)
			        st->taking->cancel();
		        st->taking.reset();
		        m_send->setEnabled(!chosen().isEmpty() && holding());
		        m_notice->say(st->went.isEmpty() ? tr("Stopped sending; nothing went.")
		                                         : tr("Stopped sending; %1 went.").arg(st->went.join(QStringLiteral(", "))));
	        });
	return true;
}

/* THE FILES GONE, THE WORDS AFTER THEM, and what it came to said. */
void fzn_share_view::sent(const QString &to, const QByteArray &name, bool group, const QStringList &files,
                          const QString &words, const QStringList &went, const QStringList &failed, QString why)
{
	/* WHAT CAME SINCE THE PRESS IS NOT WHAT WENT, sec 2202: words changed while a
	 * file was taken in, or something else shared here meanwhile, was let go
	 * unsent with the rest. */
	const bool words_since = m_text->text() != words, files_since = m_files != files;
	/* THE WORDS AFTER THE FILES, as a browser's link follows its picture. */
	bool words_went = true;
	/* A PAGE'S WORTH SHARED goes as several lines, sec 1775. */
	const QList<QByteArray> pieces = fzn_line_pieces(words.toUtf8());
	for (int i = 0; i < pieces.size() && words_went; i++) {
		const QByteArray &text = pieces[i];
		if (i)
			QThread::msleep(2); /* in order, by the millisecond */
		if ((group ? fzn_rpc_group_send(&m_rpc->c, name.constData(), (size_t)name.size(), text.constData(),
		                                (size_t)text.size())
		           : fzn_rpc_message_send(&m_rpc->c, name.constData(), (size_t)name.size(), text.constData(),
		                                  (size_t)text.size()))
		    != FZN_RPC_OK) {
			words_went = false;
			why = failed_words(m_rpc);
			if (!words_since)
				m_text->setText(QString::fromUtf8(QByteArrayList(pieces.mid(i)).join("\n")));
		}
	}
	m_send->setEnabled(!chosen().isEmpty() && holding());
	if (!failed.isEmpty() || !words_went) {
		/* WHAT DID NOT GO IS KEPT, to send again; what went is not. */
		m_files = files_since ? failed + m_files : failed;
		if (words_went && !words_since) {
			m_text->clear();
			m_text->hide();
		}
		say_shared();
		QStringList kept;
		for (const QString &file : failed)
			kept << qtkit_picked_name(file);
		if (!words_went)
			kept << tr("the words");
		m_notice->say(went.isEmpty() ? why
		                             : tr("Sent %1 to %2; %3 did not go: %4")
		                                       .arg(went.join(QStringLiteral(", ")), fzn_conversation_name(to),
		                                            kept.join(QStringLiteral(", ")), why));
		return;
	}
	const QString said = went.isEmpty() ? tr("Sent to %1.").arg(fzn_conversation_name(to))
	                                    : tr("Sent %1 to %2.").arg(went.join(QStringLiteral(", ")), fzn_conversation_name(to));
	if (!files_since)
		m_files.clear();
	if (!words_since)
		m_text->clear();
	/* THE HOST IS TOLD ONCE NOTHING IS LEFT: it closes this page. */
	if (holding()) {
		say_shared();
		m_notice->say(tr("%1 What you changed since is not sent yet.").arg(said));
		return;
	}
	let_go();
	m_notice->say(said);
	if (m_sent)
		m_sent(to);
}

bool fzn_share_view::working() const { return m_work->running(); }

void fzn_share_view::stop() { m_work->cancel(); }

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
	return m_list->currentItem() ? m_list->currentItem()->data(Qt::UserRole).toString() : QString();
}

QString fzn_share_view::status() const { return m_notice->text(); }
