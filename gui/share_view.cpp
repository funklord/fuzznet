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
#include "staged_bar.h"
#include "staged_file.h"
#include "own_way.h"
#include "tab_as_read.h"

extern "C" {
#include "../messages/attachment.h"
}

#include <qtkit/qtkit_announce.h>
#include <qtkit/qtkit_style.h>
/* A FINDER'S KEYS INTO ITS LIST, sec 1975. */
#include <qtkit/qtkit_list.h>

#include <QByteArray>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QLocale>
#include <QPushButton>
#include <QVBoxLayout>

#include <utility>

#include <string.h>

static QString failed_words(const fzn_gui_rpc *r) { return QString::fromUtf8(fzn_gui_rpc_silent(r)); }

static void show_tick(QListWidgetItem *item, bool on)
{
	item->setFlags(item->flags() & ~Qt::ItemIsUserCheckable);
	item->setCheckState(on ? Qt::Checked : Qt::Unchecked);
	item->setData(Qt::AccessibleTextRole, on ? fzn_share_view::tr("%1, chosen").arg(item->text()) : item->text());
}

fzn_share_view::fzn_share_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc)
{
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	m_work = new fzn_long_work(this);
	m_what = fzn_plain_label(this);
	m_what->setWordWrap(true);
	/* WHAT GOES, SHOWN SMALL, sec 2320: one of several taken out again before it does. */
	m_row = new fzn_staged_bar(this);
	m_row->row_alone();
	m_row->on_take_out([this](const QString &path) {
		if (m_busy)
			return;
		m_files.removeAll(path);
		say_shared();
	});
	m_to = fzn_plain_label(this);
	m_to->setWordWrap(true);
	m_to->hide();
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
	col->addWidget(m_row);
	col->addWidget(m_text);
	col->addWidget(m_filter);
	col->addWidget(m_list, 1);
	col->addWidget(m_to);
	col->addWidget(m_notice);
	{
		auto *acts = new QHBoxLayout;
		acts->addWidget(m_send);
		acts->addWidget(m_decline);
		acts->addStretch(1);
		col->addLayout(acts);
	}
	connect(m_filter, &QLineEdit::textChanged, [this](const QString &w) { set_filter(w); });
	connect(m_list, &QListWidget::currentRowChanged, [this]() { may_send(); });
	/* A SCREEN READER CHOOSES TOO, sec 1423: its double tap only selects. */
	qtkit_choose_by_screen_reader(m_list, [this](const QModelIndex &at) {
		/* CHOSEN AGAIN by the same double tap: a row left selected would not say so. */
		if (m_prepare) {
			tick(m_list->item(at.row()));
			m_list->clearSelection();
		}
	});
	connect(m_list, &QListWidget::itemActivated, [this](QListWidgetItem *) {
		if (!m_prepare)
			(void)send();
	});
	qtkit_find_by_keys(m_filter, m_list, [this](const QModelIndex &at) {
		if (m_prepare) {
			tick(m_list->item(at.row()));
			return;
		}
		m_list->setCurrentRow(at.row());
		(void)send();
	});
	connect(m_send, &QPushButton::clicked, [this]() { (void)send(); });
	connect(m_decline, &QPushButton::clicked, [this]() { decline(); });
	connect(m_text, &QLineEdit::textChanged, [this]() { may_send(); });
	m_text->hide();
	m_send->setEnabled(false);
	m_decline->setEnabled(false);
	m_what->setText(tr("Nothing to send."));
	fzn_tab_as_read(this);
}

fzn_share_view::~fzn_share_view() { delete m_rpc; }

bool fzn_share_view::set_file(const QString &path) { return set_files(QStringList(path)); }

bool fzn_share_view::set_files(const QStringList &paths)
{
	QStringList refused;

	m_files.clear();
	/* SHARED ANEW, it goes to whoever it is sent to, had they it before or not. */
	if (!m_busy) {
		m_gone.clear();
		m_gone_pieces.clear();
	}
	for (const QString &path : paths) {
		if (path.isEmpty())
			continue;
		/* A PHONE'S PICKED FILE (sec 1566), a content:// URI: no QFileInfo
		 * file, but one this app can open, and staged for the node at send. */
		if (fzn_picked_readable(path))
			m_files << path;
		else
			refused << path;
	}
	say_shared();
	if (!refused.isEmpty())
		m_notice->say(refused.size() == 1 ? tr("%1 is not a file this can send.").arg(fzn_own_way(fzn_picked_shown(refused.first())))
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
		                        .arg(fzn_own_way(qtkit_picked_name(m_files.first())), fzn_size_words(bytes)));
	else
		m_what->setText((words ? tr("Send %1 files, %2, and these words, to:") : tr("Send %1 files, %2, to:"))
		                        .arg(m_files.size())
		                        .arg(fzn_size_words(bytes)));
	m_decline->setEnabled(holding());
	m_row->say(m_files);
	fit_low();
	may_send();
}

/* NOTHING HELD after: Send off, so a second press or activation sends
 * nothing again (sec 1573). */
void fzn_share_view::let_go()
{
	m_files.clear();
	m_text->clear();
	m_text->hide();
	m_gone.clear();
	m_gone_pieces.clear();
	m_ticked.clear();
	if (m_prepare)
		for (int i = 0; i < m_list->count(); i++)
			show_tick(m_list->item(i), false);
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
		if (words.isEmpty() || fzn_conversation_called(to).contains(words, Qt::CaseInsensitive)) {
			rows << to;
		}
	for (int i = 0; i < m_list->count(); i++)
		now << m_list->item(i)->data(Qt::UserRole).toString();
	if (rows != now) {
		if (m_refill && m_refill->held()) {
			m_refill->ask();
			return;
		}
		/* NOT SELECTED AGAIN by the refill, which would be taken for a screen reader's double
		 * tap, and somebody ticked whom nobody chose. */
		if (m_prepare)
			m_list->clearSelection();
		qtkit_keep_place place(m_list, 0, Qt::UserRole);
		m_list->clear();
		for (const QString &to : rows) {
			auto *item = new QListWidgetItem(fzn_conversation_name(to), m_list);
			item->setData(Qt::UserRole, to);
			if (m_prepare)
				show_tick(item, m_ticked.contains(to));
		}
		place.restore();
	}
	/* WHY THE LIST IS EMPTY, in the list (sec 2176): narrowed to nothing it
	 * was a blank rectangle. Not read, the notice says so. */
	qtkit_say_when_empty(m_list, !m_read         ? QString()
	                             : m_all.isEmpty() ? tr("No contacts or groups yet.")
	                                               : tr("No contact or group has that in its name."));
	may_send();
}

/* A PHONE HELD SIDEWAYS has no room for the files over whom they go to: how many they are is said,
 * and to one person they are seen where they go. */
void fzn_share_view::fit_low() { m_row->setVisible(!m_files.isEmpty() && !(qtkit_finger() && width() > height())); }

void fzn_share_view::resizeEvent(QResizeEvent *event)
{
	QWidget::resizeEvent(event);
	fit_low();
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
	if (m_prepare && row >= 0)
		tick(m_list->item(row));
	may_send();
}

/* TICKED OR NOT, by the row wherever it is pressed, and said to a screen reader, which is not
 * told of a box that is not pressed itself. */
void fzn_share_view::tick(QListWidgetItem *item)
{
	if (!item || m_busy)
		return;
	const QString to = item->data(Qt::UserRole).toString();

	if (!m_ticked.removeOne(to))
		m_ticked << to;
	show_tick(item, m_ticked.contains(to));
	qtkit_announce(m_list, m_ticked.contains(to) ? tr("%1, chosen").arg(item->text()) : tr("%1, no longer chosen").arg(item->text()));
	may_send();
}

void fzn_share_view::on_prepare(std::function<bool(const QString &, const QStringList &, const QString &)> prepare)
{
	const bool first = !m_prepare;

	m_prepare = std::move(prepare);
	if (!m_prepare || !first)
		return;
	/* THE WORDS UNDER THE LIST: they come with a second one ticked, and over it they would move
	 * the next row from under the finger. */
	auto *col = (QVBoxLayout *)layout();
	col->removeWidget(m_text);
	col->insertWidget(col->indexOf(m_to) + 1, m_text);
	connect(m_list, &QListWidget::itemClicked, [this](QListWidgetItem *item) {
		tick(item);
		m_list->clearSelection();
	});
	qtkit_open_by_keys(m_list, [this](const QModelIndex &at) { tick(m_list->item(at.row())); });
	m_list->setWordWrap(true);
	m_list->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
	for (int i = 0; i < m_list->count(); i++)
		show_tick(m_list->item(i), false);
	say_shared();
}

/* WHAT THE BUTTON DOES NOW, and whether; and to whom, by name, for one ticked and then looked
 * past is still among them. */
void fzn_share_view::may_send()
{
	const QStringList to = all_chosen();
	const bool several = to.size() > 1;

	m_send->setEnabled(!to.isEmpty() && holding() && (!m_prepare || !m_busy));
	if (!m_prepare)
		return;
	QStringList names;
	for (const QString &t : to)
		names << fzn_conversation_name(t);
	m_send->setText(several ? tr("Send to %n", nullptr, (int)to.size()) : tr("Next"));
	m_send->setAccessibleName(several     ? tr("Send to %1").arg(QLocale().createSeparatedList(fzn_own_ways(names)))
	                          : to.size() ? tr("Look at it in the conversation with %1 before it is sent").arg(fzn_own_way(names[0]))
	                                      : QString());
	m_to->setText(names.isEmpty() ? QString() : tr("To %1.").arg(QLocale().createSeparatedList(fzn_own_ways(names))));
	m_to->setVisible(!names.isEmpty());
	/* WHAT GOES WITH IT is written in the conversation where it is one. */
	m_text->setPlaceholderText(m_files.isEmpty() ? QString() : tr("Write something to go with it"));
	m_text->setVisible(holding() && (several || !m_text->text().isEmpty()));
}

/* A FILE TO ONE CONVERSATION, or the words: what is kept of it having gone. */
static QString gone_file(const QString &to, const QString &path) { return to + QLatin1Char('\n') + path; }
static QString gone_words(const QString &to, const QString &words) { return to + QLatin1String("\n\n") + words; }

/* OF `words`, WHAT `to` HAS NOT HAD: all but the lines that went, where it took several and one of
 * them was refused. */
QString fzn_share_view::words_left(const QString &to, const QString &words) const
{
	const QString key = gone_words(to, words);

	if (m_gone.contains(key))
		return QString();
	const int went = m_gone_pieces.value(key);
	return went ? QString::fromUtf8(QByteArrayList(fzn_line_pieces(words.toUtf8()).mid(went)).join("\n")) : words;
}

/* WHAT GOES, AS IT STOOD WHEN SEND WAS PRESSED, and what came of it at each conversation. */
struct fzn_share_view::sending {
	struct place {
		QString to;
		QByteArray name;
		bool group = false;
		bool had = false;      /* a file went there, now or before */
		bool words_in = false; /* the words went with it */
		QStringList went;      /* names, of those sent now */
	};
	QVector<place> places;
	QStringList files, failed;
	QSet<QString> missed; /* conversations something did not reach */
	QString words, why;
	int file = 0, place_at = 0;
	std::unique_ptr<fzn_file_add_steps> taking;
};

bool fzn_share_view::send()
{
	const QStringList to = all_chosen();

	if (to.isEmpty() || !holding())
		return false;
	if (m_work->running()) {
		m_notice->say(tr("Other work runs here; wait for it, or stop it."));
		return false;
	}
	if (m_prepare && to.size() == 1) {
		/* WHAT THEY HAVE ALREADY, from a sending to several that was stopped or did not reach
		 * everybody, is not put before them again. */
		QStringList files;
		for (const QString &path : std::as_const(m_files))
			if (!m_gone.contains(gone_file(to[0], path)))
				files << path;
		const QString words = words_left(to[0], m_text->text());

		if (files.isEmpty() && words.trimmed().isEmpty()) {
			m_notice->say(tr("All of it went to %1 already.").arg(fzn_conversation_name(to[0])));
			return false;
		}
		if (!m_prepare(to[0], files, words)) {
			m_notice->say(tr("The conversation with %1 could not be opened. Nothing was sent.").arg(fzn_conversation_name(to[0])));
			return false;
		}
		let_go();
		m_notice->clear();
		return true;
	}
	/* EACH FILE STORED HERE, PRIVATE, and sent as a line, which grants it
	 * to the conversation -- the conversation's own Send a file -- taken a
	 * step at a time while the person goes on (sec 1710); then the words. */
	auto st = std::make_shared<sending>();
	for (const QString &t : to) {
		sending::place p;

		p.to = t;
		p.group = t.startsWith(QLatin1Char('@'));
		p.name = (p.group ? t.mid(1) : t).toUtf8();
		st->places << p;
	}
	st->files = m_files;
	st->words = m_text->text();
	m_busy = true;
	m_send->setEnabled(false);
	m_list->setEnabled(!m_prepare);
	m_work->start([this, st]() { return send_step(st.get()); },
	              [this, st]() {
		              if (st->taking)
			              st->taking->cancel();
		              st->taking.reset();
		              m_busy = false;
		              m_list->setEnabled(true);
		              QStringList went, where;
		              for (const sending::place &p : std::as_const(st->places)) {
			              if (!p.went.isEmpty())
				              where << fzn_conversation_name(p.to);
			              went += p.went;
		              }
		              went.removeDuplicates();
		              may_send();
		              m_notice->say(went.isEmpty()             ? tr("Stopped sending; nothing went.")
		                            : st->places.size() > 1 ? tr("Stopped sending; %1 had something already.").arg(QLocale().createSeparatedList(fzn_own_ways(where)))
		                                                    : tr("Stopped sending; %1 went.").arg(went.join(QStringLiteral(", "))));
	              });
	return true;
}

/* ONE FILE TAKEN IN ONCE, whoever it goes to, and then one line to one conversation a step, so
 * that the window is never held. The words go with the first file that does (sec 2290). */
int fzn_share_view::send_step(sending *st)
{
	if (st->file >= st->files.size()) {
		sent(*st);
		return FZN_WORK_DONE;
	}
	const QString path = st->files[st->file];
	if (!st->taking) {
		bool wanted = false;

		for (sending::place &p : st->places) {
			const bool has = m_gone.contains(gone_file(p.to, path));

			p.had = p.had || has;
			wanted = wanted || !has;
		}
		if (!wanted) {
			st->file++;
			return FZN_WORK_MORE;
		}
		st->taking.reset(new fzn_file_add_steps(&m_rpc->c, path, "share", true));
		st->place_at = 0;
		return FZN_WORK_MORE;
	}
	if (!st->place_at && !st->taking->ok()) {
		const int next = st->taking->step();

		if (next != FZN_WORK_DONE) {
			if (!st->taking->said().isEmpty())
				m_notice->offer(st->taking->said(), tr("Stop sending"), [this]() { m_work->cancel(); });
			return next;
		}
		if (!st->taking->ok()) {
			st->failed << path;
			st->why = st->taking->why();
			for (const sending::place &p : std::as_const(st->places))
				st->missed.insert(p.to);
			st->taking.reset();
			st->file++;
		}
		return FZN_WORK_MORE;
	}
	sending::place &p = st->places[st->place_at];
	if (!m_gone.contains(gone_file(p.to, path))) {
		const QByteArray base = fzn_attachment_name(st->taking->name(), (int)FZN_ATTACHMENT_NAME_MAX).toUtf8();
		const QByteArray words = st->words.trimmed().toUtf8();
		/* TOO LONG FOR A FILE'S LINE, they go after it, in as many as they take. */
		const bool with = !p.words_in && !words.isEmpty() && words.size() <= (int)FZN_ATTACHMENT_WORDS_MAX
		                  && !m_gone.contains(gone_words(p.to, st->words));

		if (fzn_rpc_message_attach_words(&m_rpc->c, p.name.constData(), (size_t)p.name.size(), p.group ? 1 : 0,
		                                 st->taking->added().root, base.constData(), (size_t)base.size(),
		                                 with ? words.constData() : nullptr, with ? (size_t)words.size() : 0u, nullptr)
		    != FZN_RPC_OK) {
			if (!st->failed.contains(path))
				st->failed << path;
			st->missed.insert(p.to);
			st->why = failed_words(m_rpc);
		} else {
			p.had = true;
			p.went << QString::fromUtf8(base);
			m_gone.insert(gone_file(p.to, path));
			if (with) {
				p.words_in = true;
				m_gone.insert(gone_words(p.to, st->words));
			}
		}
	}
	if (++st->place_at == st->places.size()) {
		st->taking.reset();
		st->file++;
	}
	return FZN_WORK_MORE;
}

/* THE FILES GONE, THE WORDS THAT DID NOT GO WITH THEM AFTER, and what it came to said. */
void fzn_share_view::sent(const sending &st)
{
	/* WHAT CAME SINCE THE PRESS IS NOT WHAT WENT, sec 2202: words changed while a
	 * file was taken in, or something else shared here meanwhile, was let go
	 * unsent with the rest. */
	const bool words_since = m_text->text() != st.words, files_since = m_files != st.files;
	const QList<QByteArray> pieces = fzn_line_pieces(st.words.toUtf8());
	QSet<QString> missed = st.missed;
	QString why = st.why, rest = st.words;
	QStringList went;
	bool words_went = true;

	for (const sending::place &p : st.places) {
		went += p.went;
		if (pieces.isEmpty() || m_gone.contains(gone_words(p.to, st.words)))
			continue;
		/* WORDS ABOUT A PICTURE THAT DID NOT GO wait for it. */
		if (!st.files.isEmpty() && !p.had) {
			words_went = false;
			continue;
		}
		/* A PAGE'S WORTH SHARED goes as several lines, sec 1775. */
		bool all = true;
		for (int i = m_gone_pieces.value(gone_words(p.to, st.words)); i < pieces.size() && all; i++) {
			const QByteArray &text = pieces[i];
			if (i)
				QThread::msleep(2); /* in order, by the millisecond */
			if ((p.group ? fzn_rpc_group_send(&m_rpc->c, p.name.constData(), (size_t)p.name.size(), text.constData(),
			                                  (size_t)text.size())
			             : fzn_rpc_message_send(&m_rpc->c, p.name.constData(), (size_t)p.name.size(), text.constData(),
			                                    (size_t)text.size()))
			    != FZN_RPC_OK) {
				all = words_went = false;
				missed.insert(p.to);
				why = failed_words(m_rpc);
				/* TO ONE, only what did not go is left. */
				if (st.places.size() > 1)
					m_gone_pieces.insert(gone_words(p.to, st.words), i);
				else
					rest = QString::fromUtf8(QByteArrayList(pieces.mid(i)).join("\n"));
			}
		}
		if (all)
			m_gone.insert(gone_words(p.to, st.words));
	}
	went.removeDuplicates();
	m_busy = false;
	m_list->setEnabled(true);
	QStringList reached, not_reached;
	bool some = false;
	for (const sending::place &p : st.places) {
		(missed.contains(p.to) ? not_reached : reached) << fzn_conversation_name(p.to);
		some = some || (missed.contains(p.to) && !p.went.isEmpty());
	}
	const QString to = QLocale().createSeparatedList(reached);
	if (!missed.isEmpty()) {
		/* WHAT DID NOT GO IS KEPT, and whom it did not reach, to send again; what went is
		 * not. */
		m_files = files_since ? st.failed + m_files : st.failed;
		if (!words_since) {
			m_text->setText(words_went ? QString() : rest);
			if (words_went)
				m_text->hide();
		}
		if (m_prepare) {
			m_ticked.clear();
			for (const sending::place &p : st.places)
				if (missed.contains(p.to))
					m_ticked << p.to;
			for (int i = 0; i < m_list->count(); i++)
				show_tick(m_list->item(i), m_ticked.contains(m_list->item(i)->data(Qt::UserRole).toString()));
		}
		say_shared();
		if (st.places.size() > 1) {
			const QString not_to = QLocale().createSeparatedList(not_reached);

			const QString not_said = some ? tr("Not all of it went to %1: %2").arg(not_to, why) : tr("Not sent to %1: %2").arg(not_to, why);
			m_notice->say(reached.isEmpty() ? not_said : tr("Sent to %1. %2").arg(fzn_own_way(to), not_said));
			return;
		}
		QStringList kept;
		for (const QString &file : st.failed)
			kept << qtkit_picked_name(file);
		if (!words_went)
			kept << tr("the words");
		m_notice->say(went.isEmpty() ? why
		                             : tr("Sent %1 to %2; %3 did not go: %4")
		                                       .arg(went.join(QStringLiteral(", ")), fzn_own_way(not_reached[0]), fzn_own_ways(kept).join(QStringLiteral(", ")),
		                                            why));
		return;
	}
	const QString said = went.isEmpty() ? tr("Sent to %1.").arg(fzn_own_way(to)) : tr("Sent %1 to %2.").arg(went.join(QStringLiteral(", ")), fzn_own_way(to));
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
		m_sent(st.places[0].to);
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
	if (m_prepare)
		return m_ticked.value(0);
	return m_list->currentItem() ? m_list->currentItem()->data(Qt::UserRole).toString() : QString();
}

QStringList fzn_share_view::all_chosen() const
{
	return m_prepare ? m_ticked : chosen().isEmpty() ? QStringList() : QStringList(chosen());
}

QString fzn_share_view::send_words() const { return m_send->text(); }

QString fzn_share_view::status() const { return m_notice->text(); }
