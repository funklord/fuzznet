/*
 * gui/space_view.h -- what takes space on this device, sec 2301: what it keeps, the largest
 * first, each conversation by the files sent in it; one of them opened to its files, and the
 * ticked ones let go of here.
 *
 * ONLY HERE. The line stays, no other device hears of it, and the file can be fetched again
 * from whoever has it. So each file says who that is: one that only this device has is marked,
 * is left where the others go, and goes only by a button of its own, which says what is lost.
 *
 * A page of the view that hosts it and never a window: the library's (library_view.h), or one
 * conversation's alone (conversation_view.h). Counting takes the node a moment where much is
 * kept, so it is asked in steps from the event loop (long_work.h).
 *
 * Header-only, with no Q_OBJECT, so a host needs no moc for it.
 */
#ifndef FZN_GUI_SPACE_VIEW_H
#define FZN_GUI_SPACE_VIEW_H

#include "compact.h"
#include "words_button.h"
#include "conversation_name.h"
#include "long_work.h"
#include "plain_label.h"
#include "rpc_ask.h"
#include "size_words.h"
#include "own_way.h"
#include "tab_as_read.h"

#include <qtkit/qtkit_announce.h>
#include <qtkit/qtkit_flow_layout.h>
#include <qtkit/qtkit_list.h>

extern "C" {
#include "../local/rpc.h"
}

#include <QByteArray>
#include <QDateTime>
#include <QKeyEvent>
#include <QLabel>
#include <QListWidget>
#include <QLocale>
#include <QPainter>
#include <QPushButton>
#include <QSet>
#include <QStringList>
#include <QStyledItemDelegate>
#include <QVBoxLayout>
#include <QVector>
#include <QWidget>

#include <algorithm>
#include <functional>
#include <memory>
#include <string.h>
#include <utility>

/* A ROW WITH ITS SHARE under it: as long as its size is beside the largest's. */
class fzn_space_bars : public QStyledItemDelegate {
      public:
	static constexpr int SHARE = Qt::UserRole + 8, BAR_PX = 4;

	explicit fzn_space_bars(QObject *parent) : QStyledItemDelegate(parent) {}
	int least_px = 0;

	QSize sizeHint(const QStyleOptionViewItem &option, const QModelIndex &index) const override
	{
		const QSize s = QStyledItemDelegate::sizeHint(option, index);

		return QSize(s.width(), std::max(s.height() + 2 * BAR_PX, least_px));
	}
	void paint(QPainter *p, const QStyleOptionViewItem &option, const QModelIndex &index) const override
	{
		QStyleOptionViewItem words = option;
		const int margin = 2 * BAR_PX;
		const double share = index.data(SHARE).toDouble();
		const QRect r = option.rect;

		words.rect.setBottom(r.bottom() - 2 * BAR_PX);
		/* THE WHOLE ROW is marked where it is chosen, its bar too. */
		if (option.state & QStyle::State_Selected)
			p->fillRect(r, option.palette.brush(QPalette::Highlight));
		QStyledItemDelegate::paint(p, words, index);
		const int width = (int)((r.width() - 2 * margin) * std::min(share, 1.0));
		p->fillRect(QRect(r.left() + margin, r.bottom() - BAR_PX - 1, std::max(width, 1), BAR_PX),
		            option.palette.brush(option.state & QStyle::State_Selected ? QPalette::HighlightedText : QPalette::Highlight));
	}
};

class fzn_space_view : public QWidget {
      public:
	/* `rpc` the host view's, which outlives the page. */
	explicit fzn_space_view(fzn_gui_rpc *rpc, QWidget *parent = nullptr) : QWidget(parent), m_rpc(rpc), m_work(new fzn_long_work(this))
	{
		auto *col = new QVBoxLayout(this);
		auto *row = new qtkit_flow_layout(nullptr, -1, -1, -1);

		fzn_no_margins(col);
		m_said = fzn_plain_label(this);
		m_said->setWordWrap(true);
		m_list = new QListWidget(this);
		m_list->setAccessibleName(tr("What takes space on this device"));
		m_list->setWordWrap(true);
		m_list->setResizeMode(QListView::Adjust);
		m_list->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
		m_bars = new fzn_space_bars(m_list);
		m_list->setItemDelegate(m_bars);
		m_sum = fzn_plain_label(this);
		m_sum->setWordWrap(true);
		m_go = new QPushButton(tr("Let go of them here"), this);
		m_go->setToolTip(tr("On this device alone: the lines stay, and a file can be fetched again from whoever has it"));
		m_safe = new fzn_words_button(tr("Choose what is elsewhere too"), this);
		m_safe->setToolTip(tr("Every file that another device of yours has as well"));
		m_anyway = new QPushButton(this);
		m_back = new QPushButton(tr("Back"), this);
		m_again = new QPushButton(tr("Count again"), this);
		for (QPushButton *b : buttons())
			row->addWidget(b);
		col->addWidget(m_said);
		col->addWidget(m_list, 1);
		col->addWidget(m_sum);
		col->addLayout(row);
		/* BY THE ROW, wherever it is pressed, and by Space or Return; not by its box as well,
		 * which would undo it. */
		connect(m_list, &QListWidget::itemClicked, [this](QListWidgetItem *item) { press(m_list->row(item)); });
		qtkit_open_by_keys(m_list, [this](const QModelIndex &at) { press(at.row()); });
		fzn_tab_as_read(this);
		connect(m_go, &QPushButton::clicked, [this]() { (void)let_go(); });
		connect(m_anyway, &QPushButton::clicked, [this]() { (void)let_go_anyway(); });
		connect(m_safe, &QPushButton::clicked, [this]() { choose_safe(); });
		connect(m_back, &QPushButton::clicked, [this]() { back(); });
		connect(m_again, &QPushButton::clicked, [this]() { refresh(true); });
		show_acts();
	}

	/* CLOSED by Back or Escape, where it was opened on one conversation. */
	void on_close(std::function<void()> close) { m_close = std::move(close); }

	/* EVERYTHING THIS DEVICE KEEPS, asked of the node. */
	void refresh(bool anew = false)
	{
		if (m_going)
			return;
		m_key.clear();
		m_alone = false;
		m_files.clear();
		m_left.clear();
		m_list->clear();
		m_list->setAccessibleName(tr("What takes space on this device"));
		m_sum->clear();
		show_acts();
		read_kinds(anew);
	}
	/* ONE CONVERSATION'S FILES and nothing else: `name` a contact's, or a group's as `@NAME`. */
	void open_only(const QByteArray &key, const QString &name)
	{
		if (m_going)
			return;
		m_alone = true;
		open_talk(key, fzn_conversation_name(name));
	}

	/* WHAT A PERSON DOES, public because a headless test cannot click. */
	bool choose(const QString &start)
	{
		for (int i = 0; i < m_list->count(); i++)
			if (m_list->item(i)->text().startsWith(start)) {
				press(i);
				return true;
			}
		return false;
	}
	void choose_safe()
	{
		if (m_going)
			return;
		m_left.clear();
		for (int i = 0; i < m_files.size(); i++)
			put(i, !m_files[i].stays && m_files[i].heard);
		say_sum();
		qtkit_announce(m_list, m_sum->text());
	}
	bool let_go() { return send(ticked(), false); }
	/* THE ONES THAT WERE LEFT, whose loss was said over this button. */
	bool let_go_anyway() { return send(m_left, true); }
	void back()
	{
		if (m_going)
			return;
		if (m_alone) {
			m_work->cancel();
			if (m_close)
				m_close();
			return;
		}
		const QByteArray was = m_key;

		refresh();
		m_came_from = was;
	}

	/* WHAT IS ON SCREEN. */
	bool busy() const { return m_work->running(); }
	QStringList rows() const
	{
		QStringList out;

		for (int i = 0; i < m_list->count(); i++)
			out << m_list->item(i)->text();
		return out;
	}
	QString said() const { return m_said->text(); }
	QString sum() const { return m_sum->text(); }
	QVector<QByteArray> ticked() const
	{
		QVector<QByteArray> out;

		for (int i = 0; i < m_files.size(); i++)
			if (m_list->item(i)->checkState() == Qt::Checked)
				out << m_files[i].root;
		return out;
	}
	bool may_let_go() const { return m_go->isEnabled() && !m_go->isHidden(); }
	/* What is asked about separately, empty for nothing. */
	QString anyway() const { return m_anyway->isHidden() ? QString() : m_anyway->text(); }
	QVector<QPushButton *> buttons() const { return { m_go, m_anyway, m_safe, m_back, m_again }; }
	void set_least_height(int px)
	{
		for (QPushButton *b : buttons())
			b->setMinimumHeight(px);
		m_bars->least_px = px;
		m_list->doItemsLayout();
	}

      protected:
	void keyPressEvent(QKeyEvent *event) override
	{
		if ((event->key() == Qt::Key_Escape || event->key() == Qt::Key_Back) && !m_key.isEmpty() && !m_going) {
			back();
			return;
		}
		QWidget::keyPressEvent(event);
	}
	/* LOOKED AWAY FROM, it is asked no more; what was told to go goes on. */
	void hideEvent(QHideEvent *event) override
	{
		if (!m_going)
			m_work->cancel();
		QWidget::hideEvent(event);
	}

      private:
	struct file {
		QByteArray root;
		uint64_t bytes;
		bool heard; /* on another device of theirs heard from of late */
		bool stays; /* kept here by a rule, a note or a sticker pack */
	};
	/* WHAT CAME OF LETTING THEM GO, as it goes. */
	struct tally {
		QVector<QByteArray> roots, left;
		int at = 0, gone = 0, only_here = 0, not_heard = 0, kept = 0, stay = 0;
		uint64_t bytes = 0;
		QStringList why;
	};
	static constexpr int KEY = Qt::UserRole, NAME = Qt::UserRole + 1;

	/* ---- asking ---- */

	void unanswered(int rc)
	{
		m_said->setText(rc == FZN_RPC_ERR_UNKNOWN_MSG_TYPE ? tr("The fuzznet on this device is too old to say what takes space.")
		                                                   : QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
	}
	void counting(uint64_t done, uint64_t total)
	{
		m_said->setText(total > done ? tr("Counting what is kept: %1%").arg(done * 100u / total) : tr("Counting what is kept..."));
	}
	void read_kinds(bool anew)
	{
		auto first = std::make_shared<bool>(anew);

		m_work->cancel();
		m_said->setText(tr("Counting what is kept..."));
		(void)m_work->start([this, first]() -> int {
			fzn_rpc_space_t v;

			memset(&v, 0, sizeof v);
			const int rc = fzn_rpc_space(&m_rpc->c, *first, &v);
			*first = false;
			const bool counted = rc == FZN_RPC_OK && v.counted;
			if (rc != FZN_RPC_OK)
				unanswered(rc);
			else if (!counted)
				counting(v.done, v.total);
			else
				show_kinds(v);
			fzn_rpc_space_release(&v);
			return rc == FZN_RPC_OK && !counted ? FZN_WORK_WAIT : FZN_WORK_DONE;
		});
	}
	void open_talk(const QByteArray &key, const QString &name)
	{
		m_key = key;
		m_name = name;
		m_left.clear();
		m_list->setAccessibleName(tr("Files of %1 on this device").arg(fzn_own_way(name)));
		read_files(QSet<QByteArray>(), QString());
	}
	/* ITS FILES, a page at a time; `tick` the ones that stay ticked, and `came` what is said
	 * over them instead of what they are. */
	void read_files(const QSet<QByteArray> &tick, const QString &came)
	{
		struct held {
			fzn_rpc_space_files_t v;
			held() { memset(&v, 0, sizeof v); }
			~held() { fzn_rpc_space_files_release(&v); }
		};
		auto got = std::make_shared<held>();
		const int row = m_list->currentRow();

		m_work->cancel();
		if (came.isEmpty())
			m_said->setText(tr("Counting what is kept..."));
		(void)m_work->start([this, got, tick, came, row]() -> int {
			const int rc = fzn_rpc_space_files(&m_rpc->c, (const uint8_t *)m_key.constData(), &got->v);

			if (rc != FZN_RPC_OK) {
				m_files.clear();
				m_list->clear();
				unanswered(rc);
				show_acts();
				return FZN_WORK_DONE;
			}
			if (!got->v.counted) {
				if (came.isEmpty())
					counting(got->v.done, got->v.total);
				return FZN_WORK_WAIT;
			}
			if (got->v.more)
				return FZN_WORK_MORE;
			show_files(got->v, tick, came, row);
			return FZN_WORK_DONE;
		});
	}

	/* ---- shown ---- */

	static QString kind_words(int kind)
	{
		switch (kind) {
		case FZN_RPC_SPACE_LIBRARY: return tr("The library's files");
		case FZN_RPC_SPACE_BACKUPS: return tr("Versions kept of files");
		case FZN_RPC_SPACE_STICKERS: return tr("Stickers");
		case FZN_RPC_SPACE_MESSAGES: return tr("Messages");
		case FZN_RPC_SPACE_NOTES: return tr("Notes");
		case FZN_RPC_SPACE_LOGS: return tr("Logs");
		default: return tr("Everything else");
		}
	}
	void show_kinds(const fzn_rpc_space_t &v)
	{
		struct one {
			uint64_t bytes;
			QString words, name;
			QByteArray key;
		};
		QVector<one> all;
		uint64_t sum = 0;
		int at = -1;

		for (int k = FZN_RPC_SPACE_TALKS; k < FZN_RPC_SPACE_KINDS; k++) {
			sum += v.bytes[k];
			/* THE FILES OF CONVERSATIONS are the conversations' rows. */
			if (k != FZN_RPC_SPACE_TALKS && v.bytes[k])
				all << one{ v.bytes[k], tr("%1\n%2").arg(kind_words(k), fzn_size_words(v.bytes[k])), QString(), QByteArray() };
		}
		for (size_t i = 0; i < v.count; i++) {
			const fzn_rpc_space_talk_t &t = v.talks[i];
			const QByteArray key((const char *)t.key, (int)sizeof t.key);
			const QString name = !t.name[0] ? tr("Somebody who is no contact (key %1)").arg(QString::fromLatin1(key.left(4).toHex()))
			                                : fzn_conversation_name((t.group ? QStringLiteral("@") : QString()) + QString::fromUtf8(t.name));

			all << one{ t.bytes, tr("%1\n%2").arg(fzn_own_way(name), tr("%n file(s), %1", nullptr, (int)t.files).arg(fzn_size_words(t.bytes))), name, key };
		}
		std::stable_sort(all.begin(), all.end(), [](const one &a, const one &b) { return a.bytes > b.bytes; });
		m_list->clear();
		for (const one &o : all) {
			auto *item = new QListWidgetItem(o.words, m_list);

			item->setData(KEY, o.key);
			item->setData(NAME, o.name);
			item->setData(fzn_space_bars::SHARE, all[0].bytes ? (double)o.bytes / (double)all[0].bytes : 0.0);
			item->setData(Qt::AccessibleTextRole, spoken(o.key.isEmpty() ? o.words : tr("%1. Opens its files.").arg(o.words)));
			if (!o.key.isEmpty() && o.key == m_came_from)
				at = m_list->count() - 1;
		}
		/* WHERE THEY WERE, back from a conversation. */
		if (at >= 0)
			m_list->setCurrentRow(at);
		m_came_from.clear();
		const QString kept = all.isEmpty() ? tr("Nothing is kept on this device.") : tr("This device keeps %1.").arg(fzn_size_words(sum));
		const QString room = v.disk ? tr("%1 of its %2 are free.").arg(fzn_size_words(v.room), fzn_size_words(v.disk)) : QString();
		m_said->setText((kept + QLatin1Char(' ') + room + QLatin1Char(' ') + (v.count ? tr("Choose a conversation to see its files.") : QString())).simplified());
		qtkit_announce(m_list, m_said->text());
	}
	static QString file_words(const fzn_rpc_space_file_t &f)
	{
		const QString name = f.name[0] ? QString::fromUtf8(f.name) : tr("A file without a name");
		const QString who = f.outgoing ? tr("from you") : f.sender[0] ? tr("from %1").arg(fzn_own_way(QString::fromUtf8(f.sender))) : QString();
		const QString day = f.sent_ms ? QLocale().toString(QDateTime::fromMSecsSinceEpoch((qint64)f.sent_ms).date(), QLocale::ShortFormat) : QString();
		QStringList facts = { fzn_size_words(f.bytes) }, where;

		for (const QString &s : { who, day })
			if (!s.isEmpty())
				facts << s;
		if (!f.others)
			where << tr("Only on this device.");
		else if (!f.heard)
			where << tr("Also on %n device(s) of yours not heard from for a month.", nullptr, (int)f.others);
		else
			where << tr("Also on %n other device(s) of yours.", nullptr, (int)f.others);
		if (f.pinned)
			where << tr("A rule keeps it here.");
		if (f.used)
			where << tr("A note or a saved sticker pack has it.");
		if (f.kept)
			where << tr("A line you keep has it.");
		if (f.library)
			where << tr("In the library too.");
		if (f.talks > 1)
			where << tr("Sent in %n conversations.", nullptr, (int)f.talks);
		return name + QLatin1Char('\n') + facts.join(QLatin1String(", ")) + QLatin1Char('\n') + where.join(QLatin1Char(' '));
	}
	void show_files(const fzn_rpc_space_files_t &v, const QSet<QByteArray> &tick, const QString &came, int row)
	{
		uint64_t sum = 0;

		m_files.clear();
		m_list->clear();
		for (size_t i = 0; i < v.count; i++) {
			const fzn_rpc_space_file_t &f = v.files[i];
			const QByteArray root((const char *)f.root, (int)sizeof f.root);
			auto *item = new QListWidgetItem(file_words(f), m_list);

			item->setFlags(item->flags() & ~Qt::ItemIsUserCheckable);
			item->setData(fzn_space_bars::SHARE, v.files[0].bytes ? (double)f.bytes / (double)v.files[0].bytes : 0.0);
			m_files << file{ root, f.bytes, f.heard > 0, f.pinned || f.used };
			sum += f.bytes;
			put((int)i, tick.contains(root));
		}
		if (m_list->count() && row >= 0)
			m_list->setCurrentRow(std::min(row, m_list->count() - 1));
		m_said->setText(!came.isEmpty() ? came
		                : v.count       ? tr("%1: %n file(s) here, %2.", nullptr, (int)v.count).arg(fzn_own_way(m_name), fzn_size_words(sum))
		                                : tr("No file of %1 is on this device.").arg(fzn_own_way(m_name)));
		show_acts();
		say_sum();
		qtkit_announce(m_list, m_said->text());
	}
	void show_acts()
	{
		const bool files = !m_files.isEmpty();

		m_go->setVisible(files);
		m_safe->setVisible(files);
		m_sum->setVisible(files);
		m_back->setVisible(!m_key.isEmpty());
		m_again->setVisible(m_key.isEmpty());
		m_anyway->setVisible(files && !m_left.isEmpty());
		m_anyway->setText(tr("Let go of %n all the same", nullptr, (int)m_left.size()));
		for (QPushButton *b : { m_anyway, m_safe, m_back })
			b->setEnabled(!m_going);
	}
	/* A SCREEN READER reads a row as one sentence. */
	static QString spoken(QString words) { return words.replace(QLatin1Char('\n'), QLatin1String(", ")); }
	void put(int i, bool on)
	{
		QListWidgetItem *item = m_list->item(i);

		item->setCheckState(on ? Qt::Checked : Qt::Unchecked);
		item->setData(Qt::AccessibleTextRole, on ? tr("%1, chosen").arg(spoken(item->text())) : spoken(item->text()));
	}
	void press(int i)
	{
		QListWidgetItem *item = m_list->item(i);

		if (!item || m_going)
			return;
		if (m_key.isEmpty()) {
			const QByteArray key = item->data(KEY).toByteArray();

			if (!key.isEmpty()) {
				m_list->setCurrentRow(-1);
				open_talk(key, item->data(NAME).toString());
			}
			return;
		}
		if (i >= m_files.size())
			return;
		const bool on = item->checkState() != Qt::Checked;
		const QString name = item->text().section(QLatin1Char('\n'), 0, 0);

		if (on && m_files[i].stays) {
			m_sum->setText(tr("%1 stays: a rule, a note or a saved sticker pack keeps it here.").arg(fzn_own_way(name)));
			qtkit_announce(m_list, m_sum->text());
			return;
		}
		put(i, on);
		m_left.clear();
		show_acts();
		say_sum();
		qtkit_announce(m_list, (on ? tr("%1, chosen") : tr("%1, no longer chosen")).arg(fzn_own_way(name)) + QLatin1String(". ") + m_sum->text());
	}
	void say_sum()
	{
		uint64_t sum = 0;
		int n = 0;

		for (int i = 0; i < m_files.size(); i++)
			if (m_list->item(i)->checkState() == Qt::Checked) {
				sum += m_files[i].bytes;
				n++;
			}
		m_sum->setText(n ? tr("%n file(s) chosen, %1.", nullptr, n).arg(fzn_size_words(sum)) : tr("No file is chosen yet."));
		m_go->setEnabled(n && !m_going);
	}

	/* ---- let go ---- */

	bool send(const QVector<QByteArray> &roots, bool anyway)
	{
		auto t = std::make_shared<tally>();

		if (m_going || roots.isEmpty())
			return false;
		t->roots = roots;
		m_work->cancel();
		m_going = true;
		/* NOT LEFT WITHOUT A PLACE: the button pressed goes dim. */
		m_list->setFocus();
		show_acts();
		m_go->setEnabled(false);
		return m_work->start([this, t, anyway]() -> int {
			fzn_rpc_space_went_t w;
			const QByteArray root = t->roots[t->at];

			m_said->setText(tr("Letting go: %1 of %2.").arg(t->at + 1).arg(t->roots.size()));
			const int rc = fzn_rpc_space_free(&m_rpc->c, (const uint8_t *)m_key.constData(), (const uint8_t *)root.constData(), anyway, &w);
			if (rc == FZN_RPC_OK && !w.counted)
				return FZN_WORK_WAIT;
			if (rc != FZN_RPC_OK) {
				unanswered(rc);
				t->why << m_said->text();
				went(*t);
				return FZN_WORK_DONE;
			}
			weigh(*t, root, w);
			if (++t->at < t->roots.size())
				return FZN_WORK_MORE;
			went(*t);
			return FZN_WORK_DONE;
		});
	}
	static void weigh(tally &t, const QByteArray &root, const fzn_rpc_space_went_t &w)
	{
		int *of = nullptr;

		switch (w.came) {
		case FZN_RPC_SPACE_GONE:
			t.gone++;
			t.bytes += w.bytes;
			return;
		case FZN_RPC_SPACE_ONLY_HERE: of = &t.only_here; break;
		case FZN_RPC_SPACE_NOT_HEARD: of = &t.not_heard; break;
		case FZN_RPC_SPACE_KEPT: of = &t.kept; break;
		case FZN_RPC_SPACE_PINNED:
		case FZN_RPC_SPACE_USED: t.stay++; return;
		case FZN_RPC_SPACE_NOT_HERE:
		case FZN_RPC_SPACE_NOT_SENT: return; /* gone already, as the list read next shows */
		default: {
			const QString why = tr("Some could not be let go of now: %1").arg(QString::fromUtf8(w.words));

			if (!t.why.contains(why))
				t.why << why;
			return;
		}
		}
		++*of;
		t.left << root;
	}
	/* WHAT CAME OF IT, and the list as it is now. Those a person has to say again stay ticked,
	 * with what is lost over the button that does it. */
	void went(const tally &t)
	{
		QStringList out;

		if (t.gone)
			out << tr("%n file(s) let go of here, %1 freed.", nullptr, t.gone).arg(fzn_size_words(t.bytes));
		if (t.only_here)
			out << tr("%n file(s) only this device has: let go of, no device of yours has it any more.", nullptr, t.only_here);
		if (t.not_heard)
			out << tr("%n file(s) only on devices of yours not heard from for a month.", nullptr, t.not_heard);
		if (t.kept)
			out << tr("%n file(s) in a line you keep.", nullptr, t.kept);
		if (t.stay)
			out << tr("%n file(s) stay: a rule, a note or a saved sticker pack keeps them here.", nullptr, t.stay);
		out << t.why;
		m_going = false;
		m_left = t.left;
		/* FROM OUTSIDE THIS STEP, which the next reading would end. */
		const QSet<QByteArray> tick(m_left.begin(), m_left.end());
		const QString came = out.isEmpty() ? tr("They are not here any more.") : out.join(QLatin1Char('\n'));
		m_said->setText(came);
		QMetaObject::invokeMethod(this, [this, tick, came]() { read_files(tick, came); }, Qt::QueuedConnection);
	}

	fzn_gui_rpc *m_rpc;
	fzn_long_work *m_work;
	std::function<void()> m_close;
	QByteArray m_key, m_came_from; /* the conversation opened, or the one come back from */
	QString m_name;
	QVector<file> m_files;
	QVector<QByteArray> m_left;
	QLabel *m_said, *m_sum;
	QListWidget *m_list;
	fzn_space_bars *m_bars;
	QPushButton *m_go, *m_anyway, *m_safe, *m_back, *m_again;
	bool m_alone = false, m_going = false;
};

#endif /* FZN_GUI_SPACE_VIEW_H */
