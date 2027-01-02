/*
 * gui/find_lines.h -- a word found in the conversation that is open, sec 2143.
 *
 * A row to type in, above the lines; what was said with those words, newest
 * first, in their place; and one of them chosen, the lines again at that line,
 * with Older and Newer to go through the rest. The host view shows a line
 * (`on_show`) and gives way to the list (`on_listing`).
 *
 * THIS HOST'S LINES ALONE, by the one search's `list` (sec 1287) kept to the
 * conversation by its key: those are the lines the view can show, they are here
 * at once, and nobody is told the words -- where the search page, asked with a
 * contact, asks that contact's hosts (sec 1292). By the words' own order the
 * best match came first; in a conversation it is when that a person goes by.
 *
 * OR WHAT WAS SENT, sec 2144: pictures and videos, voice messages, files or
 * links alone, with words or with none -- then all of them, and Older and Newer
 * go through the pictures of a conversation where they were sent.
 *
 * Header-only, with no Q_OBJECT, so a host needs no moc for it.
 */
#ifndef FZN_GUI_FIND_LINES_H
#define FZN_GUI_FIND_LINES_H

#include "type_here.h"
#include "combo.h"
#include "compact.h"
#include "found_words.h"
#include "plain_label.h"
#include "rpc_ask.h"
#include "voice_words.h"
#include "own_way.h"
#include <qtkit/qtkit_field.h>
#include <qtkit/qtkit_announce.h>
#include <qtkit/qtkit_flow_layout.h>
#include <qtkit/qtkit_sheet.h>

extern "C" {
#include "../local/rpc_encoding.h"
}

#include <QByteArray>
#include <QComboBox>
#include <QDateTime>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QVBoxLayout>
#include <QVector>
#include <QWidget>

#include <algorithm>
#include <functional>
#include <utility>

/* THE MOST FOUND AND LISTED: ten pages of the search's fifty. More is said, and
 * more words are what narrows it. */
#define FZN_FIND_PAGES 10

class fzn_find_lines : public QWidget {
      public:
	struct hit {
		QByteArray id; /* the line's, as its conversation lists it */
		quint64 at_ms = 0;
		QString said;
	};

	explicit fzn_find_lines(fzn_gui_rpc *rpc, QWidget *parent = nullptr) : QWidget(parent), m_rpc(rpc)
	{
		m_words = new QLineEdit(this);
		m_words->setPlaceholderText(tr("Find in this conversation"));
		m_words->setAccessibleName(tr("Words to find in this conversation"));
		m_words->setClearButtonEnabled(true);
		qtkit_name_clear_button(m_words);
		m_words->setMaxLength(200);
		m_kind = new fzn_combo_box(this);
		m_kind->setAccessibleName(tr("What to find"));
		m_kind->addItem(tr("Everything"), QString());
		m_kind->addItem(tr("Pictures and videos"), QStringLiteral(" where holds=picture|video"));
		m_kind->addItem(tr("Voice messages"), QStringLiteral(" where holds=voice"));
		m_kind->addItem(tr("Files"), QStringLiteral(" where holds=file"));
		m_kind->addItem(tr("Links"), QStringLiteral(" where holds=link"));
		m_kind->addItem(tr("Kept lines"), QStringLiteral(" where mark=kept"));
		m_go = new QPushButton(tr("Find"), this);
		m_go->setAccessibleName(tr("Find the words"));
		m_older = new QPushButton(tr("Older"), this);
		m_older->setAccessibleName(tr("The one found before this"));
		m_newer = new QPushButton(tr("Newer"), this);
		m_newer->setAccessibleName(tr("The one found after this"));
		m_all = new QPushButton(tr("List"), this);
		m_all->setAccessibleName(tr("Everything found, as a list"));
		m_close = new QPushButton(tr("Close"), this);
		m_close->setAccessibleName(tr("Close the search"));
		m_said = fzn_plain_label(this);
		m_said->setWordWrap(true);
		m_list = new QListWidget(this);
		m_list->setAccessibleName(tr("What was found"));
		m_list->setWordWrap(true);
		/* THE WORDS MARKED in each, sec 2154. */
		m_marks = new fzn_found_delegate(m_list);
		m_list->setItemDelegate(m_marks);
		m_list->hide();

		auto *col = new QVBoxLayout(this);
		auto *typed = new QHBoxLayout;
		auto *step = new qtkit_flow_layout(nullptr, -1, 6, 6);
		fzn_no_margins(col);
		typed->addWidget(m_words, 1);
		typed->addWidget(m_go);
		typed->addWidget(m_close);
		step->addWidget(m_kind);
		step->addWidget(m_older);
		step->addWidget(m_newer);
		step->addWidget(m_all);
		col->addLayout(typed);
		col->addWidget(m_said);
		col->addLayout(step);
		col->addWidget(m_list, 1);

		qtkit_enter_key(m_words, Qt::EnterKeySearch);
		connect(m_words, &QLineEdit::returnPressed, [this]() { (void)find(m_words->text()); });
		connect(m_go, &QPushButton::clicked, [this]() { (void)find(m_words->text()); });
		/* A KIND CHOSEN IS LOOKED FOR AT ONCE; everything, once words are typed. */
		connect(m_kind, QOverload<int>::of(&QComboBox::activated), [this](int) { (void)find(m_words->text()); });
		connect(m_older, &QPushButton::clicked, [this]() { (void)step_by(1); });
		connect(m_newer, &QPushButton::clicked, [this]() { (void)step_by(-1); });
		connect(m_all, &QPushButton::clicked, [this]() { listing(true); });
		connect(m_close, &QPushButton::clicked, [this]() { close_it(); });
		/* ONE CLICK OR TAP GOES THERE, and Enter; the activation some styles
		 * send after a click finds the list gone. */
		connect(m_list, &QListWidget::itemClicked, [this](QListWidgetItem *item) { (void)show_hit(m_list->row(item)); });
		connect(m_list, &QListWidget::itemActivated, [this](QListWidgetItem *item) {
			if (!m_list->isHidden())
				(void)show_hit(m_list->row(item));
		});
		qtkit_choose_by_screen_reader(m_list, [this](const QModelIndex &at) { (void)show_hit(at.row()); });
		offer();
		hide();
	}

	/* WHAT THE HOST VIEW DOES: brings its lines to one, 1 where it could, the
	 * words it was found by `looked_for`, to be marked in it (sec 2154); and
	 * hides them while what was found is listed in their place. */
	void on_show(std::function<bool(const QByteArray &id, const QString &looked_for)> show) { m_show = std::move(show); }
	void on_listing(std::function<void(bool on)> listing) { m_listing = std::move(listing); }
	/* AND WHAT IT DOES AS THIS CLOSES, by whichever way. */
	void on_close(std::function<void()> closed) { m_closed = std::move(closed); }

	/* OPENED OVER the conversation keyed `key`, as a hit is: a group's id, or
	 * this user's root XOR the contact's. */
	void open(const QByteArray &key)
	{
		m_key = key;
		m_kind->setCurrentIndex(0);
		show();
		fzn_type_here(m_words);
		m_words->selectAll();
	}
	bool opened() const { return !isHidden(); }

	/* CLOSED, what was found with it: the lines stay where they were brought. */
	void close_it()
	{
		m_found.clear();
		m_list->clear();
		m_at = -1;
		m_said->clear();
		listing(false);
		offer();
		hide();
		if (m_closed)
			m_closed();
	}

	/* WHAT A PERSON DOES, public because a headless test cannot type. */
	bool find(const QString &words)
	{
		const QByteArray w = words.simplified().toUtf8(),
		                 where = "where conversation=" + m_key.toHex() + m_kind->currentData().toString().toUtf8();
		fzn_rpc_search_hit_t after;
		bool more = true;

		if (m_words->text() != words)
			m_words->setText(words);
		m_found.clear();
		m_list->clear();
		m_at = -1;
		m_marks->looked_for = words.simplified();
		if (w.isEmpty() && m_kind->currentIndex() <= 0) {
			say(tr("Type the words to find first."));
			listing(false);
			offer();
			return false;
		}
		for (int page = 0; more && page < FZN_FIND_PAGES; page++) {
			static fzn_rpc_search_page_t got;

			if (fzn_rpc_search_list_where(&m_rpc->c, nullptr, w.constData(), where.constData(), page ? &after : nullptr, &got)
			    != FZN_RPC_OK) {
				m_found.clear();
				say(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
				listing(false);
				offer();
				return false;
			}
			for (size_t i = 0; i < got.count; i++) {
				const fzn_rpc_search_hit_t &h = got.hits[i];

				if (h.key_len == 48 && !strcmp(h.store, "lines"))
					m_found << hit{ QByteArray((const char *)h.key + 32, 16), h.time_ms,
					        said_of(QString::fromUtf8(h.snippet, (int)h.snippet_len)) };
			}
			more = got.more && got.count;
			if (got.count)
				after = got.hits[got.count - 1];
		}
		std::sort(m_found.begin(), m_found.end(), [](const hit &a, const hit &b) { return a.at_ms > b.at_ms; });
		for (const hit &h : m_found) {
			const QString when = QDateTime::fromMSecsSinceEpoch((qint64)h.at_ms).toString(QStringLiteral("yyyy-MM-dd HH:mm"))
			                     + QStringLiteral("  ");
			auto *item = new QListWidgetItem(when + fzn_own_way(h.said), m_list);

			item->setData(fzn_found_delegate::ROLE_FROM, when.size());
		}
		say(m_found.isEmpty() ? w.isEmpty() ? m_kind->currentData().toString().contains(QLatin1String("mark="))
		                                        ? tr("None are kept here.")
		                                        : tr("None were sent here.")
		                        : m_kind->currentIndex() > 0
		                                ? tr("None sent here has \"%1\" in it.").arg(fzn_own_way(words.simplified()))
		                                : tr("Nothing said here has \"%1\" in it.").arg(fzn_own_way(words.simplified()))
		    : more            ? tr("The best %n found, newest first; more words find fewer.", nullptr, (int)m_found.size())
		                      : tr("%n found, newest first.", nullptr, (int)m_found.size()));
		listing(!m_found.isEmpty());
		offer();
		return true;
	}

	/* ONLY WHAT IS OF A KIND, by its place in the chooser: 0 everything. */
	bool find_kind(int kind)
	{
		m_kind->setCurrentIndex(kind);
		return find(m_words->text());
	}

	/* THE LINE FOUND AT `row`, shown among the lines. */
	bool show_hit(int row)
	{
		if (row < 0 || row >= m_found.size())
			return false;
		m_at = row;
		m_list->setCurrentRow(row);
		listing(false);
		const bool here = m_show && m_show(m_found.at(row).id, m_marks->looked_for);
		say(here ? tr("%1 of %2 found, newest first.").arg(row + 1).arg(m_found.size())
		         : tr("%1 of %2 found: that line is not here any more.").arg(row + 1).arg(m_found.size()));
		offer();
		return here;
	}
	/* `by` 1 the next older, -1 the next newer. */
	bool step_by(int by) { return m_at >= 0 && show_hit(m_at + by); }

	QStringList found() const
	{
		QStringList out;
		for (int i = 0; i < m_list->count(); i++)
			out << m_list->item(i)->text();
		return out;
	}
	QString said() const { return m_said->text(); }
	bool listed() const { return !m_list->isHidden(); }

	/* A FINGER'S TARGETS on a phone, as the view's own buttons. */
	void set_least_height(int px)
	{
		for (QPushButton *b : { m_go, m_older, m_newer, m_all, m_close })
			b->setMinimumHeight(px);
		m_kind->setMinimumHeight(px);
	}

      protected:
	/* ESCAPE, AND A PHONE'S BACK, CLOSE IT, as they close the picture shown
	 * large. */
	void keyPressEvent(QKeyEvent *event) override
	{
		if (event->key() == Qt::Key_Escape || event->key() == Qt::Key_Back) {
			close_it();
			return;
		}
		QWidget::keyPressEvent(event);
	}

      private:
	/* A VOICE MESSAGE BY WHAT IT IS, its file's name saying it to nobody. */
	static QString said_of(const QString &snippet)
	{
		const int voice = fzn_voice_named(snippet);
		char shown[4u * 120u + 1u];
		const QByteArray raw = snippet.simplified().toUtf8();

		if (voice >= 0)
			return fzn_voice_words(voice);
		fzn_rpc_tty_escape(raw.constData(), (size_t)raw.size(), shown, sizeof shown);
		return QString::fromUtf8(shown);
	}
	void say(const QString &text)
	{
		m_said->setText(text);
		qtkit_announce(m_said, text);
	}
	void listing(bool on)
	{
		m_list->setVisible(on);
		/* THE LINES' ROOM ONLY WHILE THE LIST HAS THEIR PLACE. */
		setSizePolicy(QSizePolicy::Preferred, on ? QSizePolicy::Expanding : QSizePolicy::Maximum);
		if (m_listing)
			m_listing(on);
		offer();
	}
	void offer()
	{
		const bool shown = m_at >= 0 && m_list->isHidden();
		m_said->setVisible(!m_said->text().isEmpty());
		for (QPushButton *b : { m_older, m_newer, m_all })
			b->setVisible(shown);
		m_older->setEnabled(m_at >= 0 && m_at + 1 < m_found.size());
		m_newer->setEnabled(m_at > 0);
	}

	fzn_gui_rpc *m_rpc;
	QByteArray m_key;
	QVector<hit> m_found;
	int m_at = -1;
	std::function<bool(const QByteArray &, const QString &)> m_show;
	std::function<void(bool)> m_listing;
	std::function<void()> m_closed;
	QLineEdit *m_words;
	QComboBox *m_kind;
	QPushButton *m_go, *m_older, *m_newer, *m_all, *m_close;
	QLabel *m_said;
	QListWidget *m_list;
	fzn_found_delegate *m_marks;
};

#endif /* FZN_GUI_FIND_LINES_H */
