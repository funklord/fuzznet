/*
 * gui/later_lines.h -- the lines that wait for their time, and those not sent, sec 2186.
 *
 * A STRIP under a conversation's lines, or under the list of them all, says how many wait
 * and when the next goes -- the one that waits, by its words -- and how many were not sent.
 * "Show" opens them in the lines' place, as who has read a line is shown (line_people.h):
 * each by when it goes over its words, or why it was not sent, with Send now, Change the
 * words, Change the time and Do not send, as Telegram's scheduled messages have them.
 *
 * Header-only, with no Q_OBJECT.
 */
#ifndef FZN_GUI_LATER_LINES_H
#define FZN_GUI_LATER_LINES_H

#include "compact.h"
#include "own_way.h"
#include "keep_place.h"
#include "later_when.h"
#include "line_words.h"
#include "press_again.h"
#include "rpc_ask.h"
#include <qtkit/qtkit_list.h>

extern "C" {
#include "../messages/names.h"
#include "../messages/reply.h"
}

#include <QByteArray>
#include <QHBoxLayout>
#include <QHash>
#include <QKeyEvent>
#include <QListWidget>
#include <QScopedPointer>
#include <QStringList>

#include <stdlib.h>
#include <string.h>

struct fzn_later_row {
	QByteArray key, id, text;
	QString name; /* NAME or `@NAME`; empty where it is here no more */
	bool group = false, readable = false;
	fzn_rpc_later_state_t state = FZN_RPC_LATER_WAITING;
	qint64 due = 0;

	bool waits() const { return state == FZN_RPC_LATER_WAITING || state == FZN_RPC_LATER_CLOCK; }
	/* ITS OWN WORDS, without whom they name and what they answer. */
	QByteArray words() const
	{
		size_t n = 0;
		const char *own = fzn_message_own_words(text.constData(), (size_t)text.size(), &n);

		return QByteArray(own, (int)n);
	}
	/* WHAT A PERSON TYPED of them, and the file it goes with, sec 2290, if any. */
	QByteArray typed() const
	{
		const QByteArray own = words();

		return file().isEmpty() ? own : fzn_file_words(own);
	}
	QByteArray file() const
	{
		const QByteArray own = words();
		const size_t n = fzn_message_caption_at(own.constData(), (size_t)own.size());

		return own.left((int)(n && n < (size_t)own.size() ? n - 1u : n));
	}
	/* WORDS TO CHANGE: a person's own, a file's too, but not a voice message's or a
	 * sticker's. */
	bool plain() const
	{
		static fzn_attachment_t file;
		static fzn_sticker_ref_t sticker;
		const QByteArray own = words();

		if (readable && fzn_attachment_parse(own.constData(), (size_t)own.size(), &file))
			return fzn_voice_named(QString::fromUtf8(file.name, (int)file.name_len)) < 0;
		return readable
		       && !fzn_sticker_ref_parse(own.constData(), (size_t)own.size(), &sticker)
		       && !own.startsWith("fzn:");
	}
};

class fzn_later_lines : public QWidget {
      public:
	/* `strip_in` HOLDS THE STRIP, laid out where the host puts `strip()`. */
	fzn_later_lines(fzn_gui_rpc *rpc, QWidget *strip_in, QWidget *parent = nullptr) : QWidget(parent), m_rpc(rpc)
	{
		m_said = fzn_plain_label(this);
		m_said->setWordWrap(true);
		m_close = new QPushButton(tr("Close"), this);
		m_close->setAccessibleName(tr("Close the lines that wait"));
		m_list = new QListWidget(this);
		m_list->setAccessibleName(tr("Lines that wait to be sent"));
		m_list->setWordWrap(true);
		m_list->setAlternatingRowColors(true);
		m_list->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
		m_list->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
		m_send_now = new QPushButton(tr("Send now"), this);
		m_words = new QPushButton(tr("Change the words"), this);
		m_time = new QPushButton(tr("Change the time"), this);
		m_drop = new QPushButton(tr("Do not send"), this);
		m_place = new QPushButton(tr("Show the chat"), this);
		m_when = new fzn_later_when(this, true);
		auto *col = new QVBoxLayout(this);
		auto *top = new QHBoxLayout;
		auto *acts = new qtkit_flow_layout(nullptr, -1, 6, 6);
		fzn_no_margins(col);
		top->addWidget(m_said, 1);
		top->addWidget(m_close, 0, Qt::AlignTop);
		for (QPushButton *b : { m_send_now, m_words, m_time, m_drop, m_place })
			acts->addWidget(b);
		col->addLayout(top);
		col->addWidget(m_list, 1);
		col->addWidget(m_when);
		col->addLayout(acts);
		m_strip = new QWidget(strip_in);
		m_strip_said = fzn_plain_label(m_strip);
		m_strip_said->setWordWrap(true);
		m_show = new QPushButton(tr("Show"), m_strip);
		m_show->setAccessibleName(tr("Show the lines that wait to be sent"));
		auto *bar = new QHBoxLayout(m_strip);
		fzn_no_margins(bar);
		bar->addWidget(m_strip_said, 1);
		bar->addWidget(m_show, 0, Qt::AlignVCenter);
		m_now = new QPushButton(tr("Send now"), m_strip);
		m_now->setAccessibleName(tr("Send now what waits for the clock"));
		m_now->hide();
		bar->addWidget(m_now, 0, Qt::AlignVCenter);
		connect(m_now, &QPushButton::clicked, [this]() { (void)send_doubted(); });
		m_strip->hide();
		hide();

		connect(m_show, &QPushButton::clicked, [this]() { open(); });
		connect(m_close, &QPushButton::clicked, [this]() { close_it(); });
		connect(m_list, &QListWidget::currentRowChanged, [this](int) { chosen(); });
		qtkit_choose_by_screen_reader(m_list, nullptr);
		connect(m_send_now, &QPushButton::clicked, [this]() { (void)send_now(); });
		connect(m_drop, &QPushButton::clicked, [this]() { (void)drop(); });
		connect(m_words, &QPushButton::clicked, [this]() { (void)change_words(); });
		connect(m_place, &QPushButton::clicked, [this]() {
			const fzn_later_row *r = at();
			if (r && m_to_place && !r->name.isEmpty()) {
				const QString to = r->name;
				close_it();
				m_to_place(to);
			}
		});
		connect(m_time, &QPushButton::clicked, [this]() {
			const fzn_later_row *r = at();
			if (!r)
				return;
			/* THAT ONE, whatever is read while its time is chosen. */
			const QByteArray key = r->key, id = r->id;
			m_when->ask(m_time, m_time->mapToGlobal(QPoint(0, m_time->height())), r->due,
			            [this, key, id](qint64 t) { (void)act(key, id, FZN_RPC_LATER_MOVE, t); });
		});
	}

	QWidget *strip() const { return m_strip; }
	/* THE HOST VIEW'S LINES give way while this is open; its lines have changed; the words
	 * of one to be changed, where the host has a box for them; and one's chat, where rows
	 * are of many. */
	void on_open(std::function<void(bool)> open) { m_open = std::move(open); }
	void on_changed(std::function<void()> changed) { m_changed = std::move(changed); }
	void on_words(std::function<void(const fzn_later_row &)> words) { m_to_words = std::move(words); }
	void on_place(std::function<void(const QString &)> place) { m_to_place = std::move(place); }
	void set_hidden_file_words(fzn_hidden_file_words_t words) { m_hidden = std::move(words); }
	void set_now_ms(qint64 now) { m_when->set_now_ms(now); }
	qint64 now_ms() const { return m_when->now_ms(); }

	/* READ AGAIN, of the conversation `key` or, empty, of all. Whether the node knows of
	 * lines for later: one of before does not, and nothing is offered. */
	bool read(const QByteArray &key)
	{
		fzn_rpc_later_line_t *rows = nullptr;
		size_t count = 0;

		if (fzn_rpc_later_lines(&m_rpc->c, key.size() == 32 ? (const uint8_t *)key.constData() : nullptr, &rows, &count)
		    != FZN_RPC_OK) {
			/* NOT ANSWERED IS NOT NONE: what is shown stays. */
			if (m_rpc->c.answered) {
				m_rows.clear();
				m_late.clear();
				lay_out();
			}
			return false;
		}
		m_rows.clear();
		m_late.clear();
		for (size_t i = 0; i < count; i++) {
			const fzn_rpc_later_line_t &l = rows[i];
			fzn_later_row r;

			r.id = QByteArray((const char *)l.id, (int)sizeof l.id);
			r.due = (qint64)l.due_ms;
			if (l.state == FZN_RPC_LATER_LATE) {
				m_late.insert(r.id, r.due);
				continue;
			}
			r.key = QByteArray((const char *)l.key, (int)sizeof l.key);
			r.group = l.group != 0;
			r.readable = l.readable != 0;
			r.state = l.state;
			r.text = QByteArray(l.text, (int)l.text_len);
			if (l.name_len)
				r.name = (r.group ? QStringLiteral("@") : QString()) + QString::fromUtf8(l.name, (int)l.name_len);
			m_rows << r;
		}
		free(rows);
		m_all = key.size() != 32;
		lay_out();
		return true;
	}
	/* THOSE THAT WENT LATE, by their ids, each with when it was to go. */
	const QHash<QByteArray, qint64> &late() const { return m_late; }
	/* NOTHING OF ANY: another conversation is open. */
	void let_go()
	{
		m_rows.clear();
		m_late.clear();
		close_it();
		lay_out();
	}

	void open()
	{
		if (m_rows.isEmpty())
			return;
		show();
		lay_out();
		if (m_open)
			m_open(true);
		if (m_list->currentRow() < 0)
			m_list->setCurrentRow(0);
		m_list->setFocus();
	}
	bool opened() const { return !isHidden(); }
	/* WHETHER THE LINE `id` WAITS STILL, by the last reading. */
	bool waits_for(const QByteArray &id) const
	{
		for (const fzn_later_row &r : m_rows)
			if (r.id == id)
				return r.waits();
		return false;
	}
	void close_it()
	{
		m_when->close_it();
		if (isHidden())
			return;
		hide();
		m_strip->setVisible(!m_strip_said->text().isEmpty() && !m_rows.isEmpty());
		if (m_open)
			m_open(false);
	}

	/* WHAT A PERSON DOES, public because a headless test cannot click. */
	void select(int row) { m_list->setCurrentRow(row); }
	bool send_now() { return at() && act(at()->key, at()->id, FZN_RPC_LATER_NOW, 0); }
	/* EVERY ONE WHOSE TIME HAS COME by a clock nobody vouches for, the first due first. */
	bool send_doubted()
	{
		QList<QPair<QByteArray, QByteArray>> which;

		for (const fzn_later_row &r : m_rows)
			if (r.state == FZN_RPC_LATER_CLOCK)
				which << qMakePair(r.key, r.id);
		for (const auto &one : which)
			if (!act(one.first, one.second, FZN_RPC_LATER_NOW, 0)) {
				m_strip_said->setText(m_said->text());
				return false;
			}
		return !which.isEmpty();
	}
	bool move(qint64 t) { return at() && act(at()->key, at()->id, FZN_RPC_LATER_MOVE, t); }
	bool drop()
	{
		const fzn_later_row *r = at();

		if (!r)
			return false;
		if (!m_again.confirmed(QString::fromLatin1(r->key.toHex() + r->id.toHex()))) {
			say(r->waits() ? tr("Its words are deleted and it is not sent. Press \"Do not send\" again to do it.")
			               : tr("Its words are deleted. Press \"Delete\" again to do it."));
			return false;
		}
		return act(r->key, r->id, FZN_RPC_LATER_WITHDRAW, 0);
	}
	bool change_words()
	{
		const fzn_later_row *r = at();

		if (!r || !m_to_words || !r->waits() || !r->plain())
			return false;
		const fzn_later_row one = *r;
		close_it();
		m_to_words(one);
		return true;
	}

	/* WHAT IS ON SCREEN. */
	QString strip_words() const { return m_strip->isHidden() ? QString() : m_strip_said->text(); }
	QString said() const { return m_said->text(); }
	QStringList rows() const
	{
		QStringList out;
		for (int i = 0; i < m_list->count(); i++)
			out << m_list->item(i)->text();
		return out;
	}
	void set_least_height(int px)
	{
		for (QPushButton *b : { m_close, m_send_now, m_words, m_time, m_drop, m_place, m_show, m_now })
			b->setMinimumHeight(px);
		m_when->set_least_height(px);
	}

      protected:
	/* ESCAPE, AND A PHONE'S BACK, CLOSE IT, as they close the search. */
	void keyPressEvent(QKeyEvent *event) override
	{
		if (event->key() == Qt::Key_Escape || event->key() == Qt::Key_Back) {
			close_it();
			return;
		}
		QWidget::keyPressEvent(event);
	}

      private:
	/* WHAT ONE SAYS, a name in it as it was typed. */
	QString words_of(const fzn_later_row &r) const
	{
		if (!r.readable)
			return tr("Its words have not come to this device yet.");
		const QByteArray own = r.words();
		return fzn_line_words(own.constData(), (size_t)own.size(), m_hidden);
	}
	QString head_of(const fzn_later_row &r) const
	{
		const QString when = fzn_due_words(r.due, now_ms());

		switch (r.state) {
		case FZN_RPC_LATER_CLOCK:
			return tr("Was to go %1. It waits until this device knows that its clock is right.").arg(when);
		case FZN_RPC_LATER_GONE:
			return r.group ? tr("Not sent %1: the group was no longer here.").arg(when)
			               : tr("Not sent %1: they were no contact of yours any more.").arg(when);
		case FZN_RPC_LATER_BARRED:
			return tr("Not sent %1: you could not write there any more.").arg(when);
		case FZN_RPC_LATER_TAKEN_OUT:
			return tr("Not sent: it was written on a device you took out, to go %1.").arg(when);
		default:
			/* DUE, AND NOT GONE: the device it was written on is off, or it would not be written. */
			return r.due + LATE_MS < now_ms() ? tr("Was to go %1, and has not gone yet.").arg(when) : tr("Goes %1.").arg(when);
		}
	}
	void lay_out()
	{
		int waits = 0, unsent = 0, doubted = 0;
		const fzn_later_row *next = nullptr;

		for (const fzn_later_row &r : m_rows) {
			waits += r.waits();
			unsent += !r.waits();
			doubted += r.state == FZN_RPC_LATER_CLOCK;
			if (r.waits() && !next)
				next = &r;
		}
		QStringList said;
		if (waits == 1 && !m_all) {
			QString words = words_of(*next).simplified();
			if (words.size() > 60)
				words = words.left(59) + QChar(0x2026);
			said << tr("%1 \"%2\"", "when a line goes, and its words").arg(head_of(*next), words);
		} else if (waits && doubted) {
			said << tr("%n line(s) whose time has come wait until this device knows that its clock is right.", nullptr, doubted);
			if (waits > doubted)
				said << tr("%n more wait(s) for a later time.", nullptr, waits - doubted);
		} else if (waits) {
			said << tr("%n line(s) wait to be sent, the next %1.", nullptr, waits).arg(fzn_due_words(next->due, now_ms()));
		}
		if (unsent)
			said << tr("%n line(s) not sent.", nullptr, unsent);
		const QString now = said.join(QLatin1Char(' '));
		/* ONE NOT SENT IS SAID ALOUD as it is found: nobody is looking for it. */
		if (unsent > m_unsent)
			qtkit_announce(m_strip, now);
		m_unsent = unsent;
		m_strip_said->setText(now);
		m_now->setVisible(doubted > 0);
		m_strip->setVisible(!now.isEmpty() && isHidden());
		if (isHidden())
			return;
		if (m_rows.isEmpty()) {
			close_it();
			return;
		}
		if (m_said->text().isEmpty() || !m_kept_said)
			m_said->setText(tr("Lines that wait to be sent"));
		m_kept_said = false;
		{
			const QSignalBlocker quiet(m_list);
			fzn_keep_place place(m_list, 0, Qt::UserRole);

			m_list->clear();
			for (const fzn_later_row &r : m_rows) {
				const QString to = !m_all ? QString() : r.name.isEmpty() ? tr("To a chat that is gone") : tr("To %1").arg(fzn_own_way(shown(r.name)));
				auto *item = new QListWidgetItem((to.isEmpty() ? QString() : to + QLatin1Char('\n')) + head_of(r) + QLatin1Char('\n')
				                                         + words_of(r),
				                                 m_list);
				item->setData(Qt::UserRole, r.key + r.id);
			}
		}
		chosen();
	}
	static QString shown(const QString &name)
	{
		const bool group = name.startsWith(QLatin1Char('@'));
		const QByteArray raw = (group ? name.mid(1) : name).toUtf8();
		char out[4u * 64u + 1u];

		fzn_rpc_tty_escape(raw.constData(), (size_t)raw.size(), out, sizeof out);
		return QString::fromUtf8(out);
	}
	const fzn_later_row *at() const
	{
		const int row = m_list->currentRow();

		return !isHidden() && row >= 0 && row < m_rows.size() ? &m_rows[row] : nullptr;
	}
	void chosen()
	{
		const fzn_later_row *r = at();

		for (QPushButton *b : { m_send_now, m_time, m_drop })
			b->setEnabled(r != nullptr);
		/* NOBODY TO SEND IT TO is not mended by another try. */
		if (r && r->name.isEmpty()) {
			m_send_now->setEnabled(false);
			m_time->setEnabled(false);
		}
		m_drop->setText(!r || r->waits() ? tr("Do not send") : tr("Delete"));
		m_words->setVisible((bool)m_to_words);
		m_words->setEnabled(r && r->waits() && r->plain());
		m_place->setVisible((bool)m_to_place);
		m_place->setEnabled(r && !r->name.isEmpty());
	}
	void say(const QString &words)
	{
		m_said->setText(words);
		m_kept_said = true;
		qtkit_announce(this, words);
	}
	bool act(const QByteArray &key, const QByteArray &id, fzn_rpc_later_act_t what, qint64 t)
	{
		if (fzn_rpc_later_do(&m_rpc->c, (const uint8_t *)key.constData(), (const uint8_t *)id.constData(), what, (uint64_t)t)
		    != FZN_RPC_OK) {
			say(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
			return false;
		}
		say(what == FZN_RPC_LATER_NOW    ? tr("Sent.")
		    : what == FZN_RPC_LATER_MOVE ? tr("It goes %1.").arg(fzn_due_words(t, now_ms()))
		                                 : tr("Deleted."));
		if (m_changed)
			m_changed();
		return true;
	}

	/* HOW LONG AFTER ITS TIME it is still about to go: another device waits half a minute. */
	static constexpr qint64 LATE_MS = 120000;

	fzn_gui_rpc *m_rpc;
	QVector<fzn_later_row> m_rows;
	QHash<QByteArray, qint64> m_late;
	bool m_all = false, m_kept_said = false;
	int m_unsent = 0;
	fzn_press_again m_again;
	fzn_hidden_file_words_t m_hidden;
	std::function<void(bool)> m_open;
	std::function<void()> m_changed;
	std::function<void(const fzn_later_row &)> m_to_words;
	std::function<void(const QString &)> m_to_place;
	QLabel *m_said, *m_strip_said;
	QListWidget *m_list;
	QPushButton *m_close, *m_send_now, *m_words, *m_time, *m_drop, *m_place, *m_show, *m_now;
	fzn_later_when *m_when;
	QWidget *m_strip;
};

#endif /* FZN_GUI_LATER_LINES_H */
