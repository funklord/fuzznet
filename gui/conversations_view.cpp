/* Every conversation, as a list: gui/conversations_view.h, sec 1138. */
#include "fade_words.h"
#include "pin_bar.h"
#include "face.h"
#include "conversations_view.h"
#include "tab_as_read.h"
#include "type_here.h"
#include "contrast.h"
#include "compact.h"
#include "count_words.h"
#include "answer_near.h"
#include "plain_label.h"
#include "menu_exec.h"
#include <qtkit/qtkit_field.h>
#include <qtkit/qtkit_finger.h>
#include <qtkit/qtkit_flow_layout.h>
#include <qtkit/qtkit_sheet.h>
#include "phone_layout.h"
#include <qtkit/qtkit_contrast.h>
#include <qtkit/qtkit_list.h>
#include "blocked_people.h"
#include "later_lines.h"
#include "quiet_page.h"
#include "notice_line.h"
#include <qtkit/qtkit_refill.h>

#include "rpc_ask.h"
#include "staged_kept.h"
#include "voice_words.h"
#include "hidden_file_words.h"

extern "C" {
#include "../messages/reply.h"
#include "../local/rpc_encoding.h"
}

#include <array>

#include <QAction>
#include <QApplication>
#include <QByteArray>
#include <QColor>
#include <QDateTime>
#include <QEvent>
#include <QFont>
#include <QHBoxLayout>
#include <QHash>
#include <QHeaderView>
#include <QIcon>
#include <QLabel>
#include <QLocale>
#include <QMenu>
#include "conversation_export.h"
#include "share_reach.h"
#include "own_way.h"
#include <QPainter>
#include <QPixmap>
#include <QLineEdit>
#include <QPushButton>
#include <QResizeEvent>
#include <QScrollBar>
#include <QSet>
#include <QStyle>
#include <QStyledItemDelegate>
#include <QTimer>
#include <QTreeWidget>
#include <QTreeWidgetItemIterator>

#include <algorithm>
#include <cmath>
#include <QVBoxLayout>

#include <stdlib.h>
#include <string.h>
#include <time.h>

/* The most conversations shown: past it the listing is cut and said so. */
/* ROOM FOR THE FIRST REFRESH; grown to what the node holds (sec 1496). */
#define CONVERSATIONS_FIRST 1024u

/* A ROW'S ITEM carries what to open it by, and what kind of row it is. */
#define ROLE_OPEN (Qt::UserRole)
#define ROLE_KIND (Qt::UserRole + 1)
#define ROLE_KEY (Qt::UserRole + 2)
/* Why a contact no longer active is sent nothing, or empty, sec 1499. */
#define ROLE_STANDING (Qt::UserRole + 3)
/* How many characters of column 0's text are the name, sec 1517. */
#define ROLE_NAME_LEN (Qt::UserRole + 4)
/* WHAT A ROW IS KNOWN BY across a refill: what it opens, and a heading, which
 * opens nothing, by a word of its own. */
#define ROLE_PLACE (Qt::UserRole + 5)
enum { ROW_CONTACT = 1, ROW_GROUP = 2, ROW_UNNAMED = 3, ROW_AWAY = 4 };

QString fzn_conversations_view::row_shown(const QFontMetrics &fm, const QString &name, const QString &rest,
                                          int width)
{
	const int name_w = fm.horizontalAdvance(name);

	/* THE NAME SET APART once it is cut, so that the mark of the cut is at the end of it as it
	 * is read (sec 2370). */
	if (name_w >= width)
		return fzn_own_way(fm.elidedText(name, Qt::ElideRight, width));
	if (fm.horizontalAdvance(name + rest) <= width)
		return fzn_own_way(name) + rest;
	return fzn_own_way(name) + fm.elidedText(rest, Qt::ElideRight, width - name_w);
}

/* COLUMN 0 DRAWN NAME FIRST, sec 1517: the name and the newest line are
 * one text, so a narrow pane cut the name with the line -- "Ana -- ..."
 * on every row (fuzzypickles' inbox 20261127T1009Z). The item keeps the
 * whole text, which a screen reader says; only what is drawn is cut, and
 * after the name. */
class row_delegate : public QStyledItemDelegate {
public:
	using QStyledItemDelegate::QStyledItemDelegate;
	void paint(QPainter *painter, const QStyleOptionViewItem &option, const QModelIndex &index) const override
	{
		const int name_len = index.data(ROLE_NAME_LEN).toInt();
		if (name_len <= 0) {
			QStyledItemDelegate::paint(painter, option, index);
			return;
		}
		QStyleOptionViewItem opt = option;
		initStyleOption(&opt, index);
		const QWidget *w = opt.widget;
		QStyle *style = w ? w->style() : QApplication::style();
		const QRect text_rect = style->subElementRect(QStyle::SE_ItemViewItemText, &opt, w);
		/* THE STYLE'S OWN MARGIN either side of the text. */
		const int margin = style->pixelMetric(QStyle::PM_FocusFrameHMargin, nullptr, w) + 1;
		const QString text = opt.text;
		opt.text = fzn_conversations_view::row_shown(opt.fontMetrics, text.left(name_len), text.mid(name_len),
		                                             text_rect.width() - 2 * margin);
		opt.textElideMode = Qt::ElideNone;
		opt.features &= ~QStyleOptionViewItem::WrapText;
		style->drawControl(QStyle::CE_ItemViewItem, &opt, painter, w);
	}
};

static QString failed_words(const fzn_gui_rpc *r)
{
	return QString::fromUtf8(fzn_gui_rpc_silent(r));
}

static QString said(const char *text, size_t len)
{
	char shown[4u * FZN_RPC_NEWEST_TEXT_MAX + 1u];
	/* ON ONE ROW, a message of several lines too (sec 1775). */
	const QByteArray row = QByteArray(text, (int)len).replace('\n', ' ');
	fzn_rpc_tty_escape(row.constData(), (size_t)row.size(), shown, sizeof shown);
	return QString::fromUtf8(shown);
}

/* WHEN, in the reader's own time: the time today, the date before. */
static QString when_words(uint32_t now, uint64_t ms)
{
	QDateTime at = QDateTime::fromMSecsSinceEpoch((qint64)ms);
	QDateTime today = QDateTime::fromSecsSinceEpoch((qint64)now);
	return at.date() == today.date() ? at.toString(QStringLiteral("HH:mm"))
	                                 : at.toString(QStringLiteral("yyyy-MM-dd"));
}

/* HOW LONG A CONVERSATION IS MUTED, sec 2153, as its row's menu offers it: what
 * WhatsApp and Signal offer, an hour to a week and for good, and the morning,
 * which is what a person going to bed means by eight hours. */
static const char *const MUTE_FOR[] = {
	QT_TRANSLATE_NOOP("QObject", "Mute: for an hour"),
	QT_TRANSLATE_NOOP("QObject", "Mute: for eight hours"),
	QT_TRANSLATE_NOOP("QObject", "Mute: until eight in the morning"),
	QT_TRANSLATE_NOOP("QObject", "Mute: for a week"),
	QT_TRANSLATE_NOOP("QObject", "Mute: until I unmute it"),
};

/* AND THE SAME ON THIS DEVICE ALONE, sec 2180, a menu under that one: a phone kept quiet at
 * night while the desk is not. Each as the one above in its place. */
static const char *const MUTE_HERE_FOR[] = {
	QT_TRANSLATE_NOOP("QObject", "Mute: On this device only: for an hour"),
	QT_TRANSLATE_NOOP("QObject", "Mute: On this device only: for eight hours"),
	QT_TRANSLATE_NOOP("QObject", "Mute: On this device only: until eight in the morning"),
	QT_TRANSLATE_NOOP("QObject", "Mute: On this device only: for a week"),
	QT_TRANSLATE_NOOP("QObject", "Mute: On this device only: until I unmute it"),
};
static_assert(sizeof(MUTE_HERE_FOR) == sizeof(MUTE_FOR), "one for each");

/* THE SECONDS each is from `now`, its end on a whole minute so that what is
 * shown is when it ends; 0 for good. THE MORNING is the next one at least four
 * hours off: chosen past midnight it is today's. */
static uint32_t mute_seconds(int which, uint32_t now)
{
	if (which == 2) {
		const QDateTime at = QDateTime::fromSecsSinceEpoch((qint64)now);
		QDateTime end(at.date(), QTime(8, 0));

		if (at.secsTo(end) < 4 * 3600)
			end = QDateTime(at.date().addDays(1), QTime(8, 0));
		return (uint32_t)at.secsTo(end);
	}
	const uint32_t s = which == 0 ? 3600u : which == 1 ? 8u * 3600u : which == 3 ? 7u * 86400u : 0u;

	return s ? s + (60u - (now + s) % 60u) % 60u : 0u;
}

/* UNTIL WHEN, by this machine's clock: the time where that is within a day, and
 * the day where it is further. */
static QString mute_words(uint32_t now, uint32_t left, bool here = false)
{
	const QDateTime end = QDateTime::fromSecsSinceEpoch(((qint64)now + left + 30) / 60 * 60);

	if (!left)
		return here ? QObject::tr("muted here") : QObject::tr("muted");
	return (here ? QObject::tr("muted here until %1") : QObject::tr("muted until %1"))
	        .arg(left < 86400u ? end.toString(QStringLiteral("HH:mm"))
	                           : QLocale().toString(end.date(), QStringLiteral("ddd d MMM")));
}

/* WHAT THE NEWEST LINE SAYS, with who wrote it where that is not plain;
 * a file not to be had in `hidden`'s words (sec 2089), and a group's writer who is no contact
 * by what they call themselves, as `faces` has it (sec 2282). */
static QString line_words(const fzn_rpc_newest_entry_t *e, const fzn_hidden_file_words_t &hidden, const fzn_faces &faces,
                          const fzn_blocked_people &blocked)
{
	/* NOR HERE THE WORDS of somebody blocked, sec 2293. */
	if (blocked.hides(e->sender, e->sender_len))
		return fzn_blocked_people::said(false);
	QString what;
	switch ((fzn_rpc_newest_kind_t)e->kind) {
	case FZN_RPC_NEWEST_FILE: {
		/* THE WORDS IT CAME WITH on a line of their own after its name, sec 2290, which no
		 * name holds. */
		const char *under = (const char *)memchr(e->text, '\n', e->text_len);
		const size_t name_len = under ? (size_t)(under - e->text) : e->text_len;
		const int voice = fzn_voice_named(QString::fromUtf8(e->text, (int)name_len));

		if (under)
			what = QObject::tr("%1: %2", "a file, and the words it came with")
			               .arg(fzn_file_kind_words(e->text, name_len), fzn_own_way(said(under + 1, e->text_len - name_len - 1u)));
		else
			what = voice >= 0 ? fzn_voice_words(voice) : QObject::tr("a file: %1").arg(fzn_own_way(said(e->text, e->text_len)));
		break;
	}
	case FZN_RPC_NEWEST_STICKER:
		what = e->text_len ? QObject::tr("a sticker: %1").arg(fzn_own_way(said(e->text, e->text_len)))
		                   : QObject::tr("a sticker");
		break;
	case FZN_RPC_NEWEST_SHELL:
		what = QObject::tr("a line that can no longer be read");
		break;
	case FZN_RPC_NEWEST_UNSENT:
		what = QObject::tr("a line taken back");
		break;
	/* SENT IN THIS USER'S NAME FROM A DEVICE THEY TOOK OUT, fuzznet sec 2043: never "you". */
	case FZN_RPC_NEWEST_TAKEN_OUT:
		return QObject::tr("a device you took out: %1").arg(fzn_own_way(said(e->text, e->text_len)));
	case FZN_RPC_NEWEST_TEXT: {
		/* A REPLY BY ITS OWN WORDS, A REACTION AS ONE, sec 1282: never the
		 * reference either rides in. */
		uint8_t id[FZN_MESSAGE_ID_LEN];
		size_t at = 0, n = 0;

		/* A FILE NOT TO BE HAD, sec 2089: refused for a name that hides, it
		 * came as words and was shown as its raw reference. */
		if (fzn_message_reply_parse(e->text, e->text_len, id, &at)) {
			if (!fzn_hidden_file_said(e->text + at, e->text_len - at, hidden, &what))
				what = fzn_own_way(said(e->text + at, e->text_len - at));
		} else if (fzn_hidden_file_said(e->text, e->text_len, hidden, &what)) {
			/* said */
		} else if (fzn_poll_said(e->text, e->text_len, &what)) {
			/* A POLL, A VOTE, AN END, sec 2272. */
		} else if (fzn_person_done(e->text, e->text_len, &what)) {
			/* SOMEBODY INTRODUCED, sec 2284. */
		} else if (fzn_fade_said(e->text, e->text_len, e->outgoing, &what)
		           || fzn_pin_said(e->text, e->text_len, e->outgoing, &what)) {
			return what;
		} else if (fzn_message_edit_parse(e->text, e->text_len, id, &at))
			what = QObject::tr("changed a line: %1").arg(fzn_own_way(said(e->text + at, e->text_len - at)));
		else if (fzn_message_reaction_parse(e->text, e->text_len, id, &at, &n))
			what = n ? QObject::tr("reacted %1").arg(fzn_own_way(said(e->text + at, n))) : QObject::tr("took back a reaction");
		else
			what = fzn_own_way(said(e->text, e->text_len));
		break;
	}
	case FZN_RPC_NEWEST_NONE:
		return QObject::tr("nothing said yet");
	case FZN_RPC_NEWEST_CALL: {
		/* A CALL NEWER THAN ANY LINE, sec 1270, as a list says one. */
		const bool video = (e->call_kinds & 2u) != 0;
		const uint32_t sec = e->call_seconds;

		switch (e->call_outcome) {
		case FZN_RPC_CALL_ANSWERED:
			return (video ? QObject::tr("Video call, %1") : QObject::tr("Voice call, %1"))
			        .arg(sec >= 3600u ? QStringLiteral("%1:%2:%3")
			                                    .arg(sec / 3600u)
			                                    .arg(sec / 60u % 60u, 2, 10, QLatin1Char('0'))
			                                    .arg(sec % 60u, 2, 10, QLatin1Char('0'))
			                          : QStringLiteral("%1:%2").arg(sec / 60u).arg(sec % 60u, 2, 10, QLatin1Char('0')));
		case FZN_RPC_CALL_MISSED:
			return video ? QObject::tr("Missed video call") : QObject::tr("Missed call");
		case FZN_RPC_CALL_DECLINED:
			return QObject::tr("Declined call");
		case FZN_RPC_CALL_BUSY:
		case FZN_RPC_CALL_NO_ANSWER:
			return QObject::tr("Call, no answer");
		case FZN_RPC_CALL_ELSEWHERE:
			return QObject::tr("Call taken on another device");
		default:
			return QObject::tr("Call did not connect");
		}
	}
	}
	if (e->outgoing)
		return QObject::tr("you: %1").arg(what);
	if (e->sender_len)
		return QStringLiteral("%1: %2").arg(fzn_own_way(faces.writer(said(e->sender, e->sender_len))), what);
	return what;
}

/* WHICH ROW AN ITEM IS, as `open` and `act` count them, in either layout. */
static bool place_of(const QTreeWidget *tree, QTreeWidgetItem *item, bool flat, int *group, int *row)
{
	if (!item)
		return false;
	if (!flat) {
		QTreeWidgetItem *head = item->parent();
		if (!head)
			return false;
		*group = tree->indexOfTopLevelItem(head);
		*row = head->indexOfChild(item);
		return true;
	}
	/* THOSE PUT AWAY are under a row of their own on a phone too. */
	if (item->parent()) {
		*group = 2;
		*row = item->parent()->indexOfChild(item);
		return true;
	}
	if (item->data(0, ROLE_KIND).toInt() == ROW_AWAY)
		return false;
	const bool is_group = item->data(0, ROLE_KIND).toInt() == ROW_GROUP;
	*group = is_group ? 1 : 0;
	*row = 0;
	for (int i = 0; i < tree->indexOfTopLevelItem(item); i++)
		*row += (tree->topLevelItem(i)->data(0, ROLE_KIND).toInt() == ROW_GROUP) == is_group;
	return true;
}

fzn_conversations_view::fzn_conversations_view(fzn_notebook_view_ask_t ask, void *ask_ctx,
                                               QWidget *parent)
    : QWidget(parent), m_blocked(new fzn_blocked_people), m_rpc(new fzn_gui_rpc),
      m_faces(new fzn_faces(this, ask, ask_ctx, [this]() { draw_faces(); })), m_now(0)
{
	/* TOLD WHEN A HOST PINS THE LAYOUT, sec 1580. */
	fzn_phone_layout_watch(this);
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);

	m_tree = new QTreeWidget(this);
	m_tree->setHeaderHidden(true);
	/* THE ROW AS A MESSENGER LAYS IT OUT, sec 1232: who and the newest
	 * line; a badge the host hands in; when, on the right; and the unread
	 * count as its own mark, where a narrow row cut it first inside the
	 * text. */
	m_tree->setColumnCount(5);
	m_tree->header()->setStretchLastSection(false);
	m_tree->header()->setSectionResizeMode(0, QHeaderView::Stretch);
	/* SET BY fit_columns, not by their contents (sec 1517): a waiting
	 * text sized to its words left the name column 40 px (fuzzypickles'
	 * 20261127T1121Z). */
	for (int c = 1; c < 5; c++)
		m_tree->header()->setSectionResizeMode(c, QHeaderView::Fixed);
	m_tree->viewport()->installEventFilter(this);
	m_refill = new qtkit_refill(m_tree, [this]() { lay_out(); });
	m_tree->setWordWrap(true);
	/* NO SIDEWAYS SCROLL in a narrow pane, sec 1517: the name column takes
	 * what is left and its line is cut, never the list widened. */
	m_tree->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
	m_tree->header()->setMinimumSectionSize(0);
	m_tree->setItemDelegateForColumn(0, new row_delegate(m_tree));
	m_tree->setAccessibleName(tr("Conversations"));
	m_refresh = new QPushButton(tr("Refresh"), this);
	m_new_group = new QPushButton(tr("New group"), this);
	m_new_group->setToolTip(tr("Make a group; add its members from its menu"));
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);
	/* THE NEW GROUP'S NAME, ASKED INLINE (sec 1496): a line under the list,
	 * where a dialog blocked the window. */
	m_group_row = new QWidget(this);
	m_group_name = new QLineEdit(m_group_row);
	m_group_name->setPlaceholderText(tr("The new group's name"));
	m_group_name->setAccessibleName(tr("The new group's name"));
	m_make_group = new QPushButton(tr("Make the group"), m_group_row);
	auto *cancel_group = new QPushButton(tr("Cancel"), m_group_row);
	{
		auto *naming = new QHBoxLayout(m_group_row);
		fzn_no_margins(naming);
		naming->addWidget(m_group_name, 1);
		naming->addWidget(m_make_group);
		naming->addWidget(cancel_group);
	}
	m_group_row->hide();

	/* WRAPPED where it is narrow, sec 2297: three buttons in large letters are wider than a phone. */
	auto *row = new qtkit_flow_layout(nullptr, 0, -1, -1);
	m_quiet_button = new QPushButton(tr("Do not disturb"), this);
	m_quiet_button->setToolTip(tr("Keep everybody quiet for a while, or in hours of each day"));
	m_quiet_button->hide();
	connect(m_quiet_button, &QPushButton::clicked, [this]() { (void)open_quiet(); });
	row->addWidget(m_new_group);
	row->addWidget(m_quiet_button);
	row->addWidget(m_refresh);
	/* PART OF A NAME, sec 2145: over a list too long to look through. */
	m_mute_ends = new QTimer(this);
	m_mute_ends->setSingleShot(true);
	connect(m_mute_ends, &QTimer::timeout, this, [this] { (void)refresh(); });
	/* A CHAT'S OWN HOURS begin and end on a minute and nobody says when, sec 2297: asked each minute
	 * it is looked at, and the list read again only where they did. */
	m_hours_turn = new QTimer(this);
	m_hours_turn->setInterval(60000);
	connect(m_hours_turn, &QTimer::timeout, this, [this] {
		if (isVisible())
			(void)hours_turned();
	});
	m_hours_turn->start();
	m_named = new QLineEdit(this);
	m_named->setPlaceholderText(tr("Find a name"));
	m_named->setAccessibleName(tr("Find a conversation by name"));
	m_named->setClearButtonEnabled(true);
	qtkit_name_clear_button(m_named);
	qtkit_enter_key(m_named, Qt::EnterKeyGo);
	m_named->hide();
	connect(m_named, &QLineEdit::textChanged, [this](const QString &) {
		lay_out();
		m_status->setText(row_item(0, 0) || row_item(1, 0) || row_item(2, 0) || m_rows.isEmpty() ? QString() : tr("No conversation here has that in its name."));
	});
	/* ENTER OPENS THE FIRST of those left. */
	connect(m_named, &QLineEdit::returnPressed, [this]() {
		QTreeWidgetItem *first = m_flat ? m_tree->topLevelItem(0) : row_item(0, 0) ? row_item(0, 0) : row_item(1, 0);

		if (!first || first == away_head())
			first = row_item(2, 0);

		if (!m_named->text().trimmed().isEmpty() && first)
			opened(first->data(0, ROLE_OPEN).toString());
	});
	auto *col = new QVBoxLayout(this);
	/* DO NOT DISTURB, sec 2288: said over the list while it holds, and set in its place. */
	m_quiet = new fzn_quiet_page(m_rpc, this, this);
	m_quiet->on_open([this](bool on) {
		/* ONE PAGE IN THE LIST'S PLACE. */
		if (on)
			m_later->close_it();
		m_tree->setVisible(!on);
		if (!on)
			m_tree->setFocus();
	});
	m_quiet->on_changed([this]() { (void)refresh(); });
	col->addWidget(m_quiet->strip());
	col->addWidget(m_named);
	col->addWidget(m_tree, 1);
	col->addWidget(m_quiet, 1);
	/* EVERY LINE THAT WAITS FOR ITS TIME, sec 2186, and those not sent: one for a contact
	 * removed since is in no conversation that can be opened. */
	m_later = new fzn_later_lines(m_rpc, this, this);
	m_later->on_open([this](bool on) {
		if (on)
			m_quiet->close_it();
		m_tree->setVisible(!on);
		if (!on)
			m_tree->setFocus();
	});
	m_later->on_changed([this]() { (void)m_later->read(QByteArray()); });
	m_later->on_place([this](const QString &to) { opened(to); });
	col->addWidget(m_later, 1);
	col->addWidget(m_later->strip());
	col->addWidget(m_group_row);
	col->addLayout(row);
	col->addWidget(m_status);
	connect(m_make_group, &QPushButton::clicked, [this]() {
		if (create_group(m_group_name->text())) {
			m_group_name->clear();
			m_group_row->hide();
		}
	});
	qtkit_enter_key(m_group_name, Qt::EnterKeyDone);
	connect(m_group_name, &QLineEdit::returnPressed, [this]() { m_make_group->click(); });
	connect(cancel_group, &QPushButton::clicked, [this]() {
		m_group_name->clear();
		m_group_row->hide();
	});

	/* A SCREEN READER OPENS ONE TOO, sec 1423: its double tap only selects,
	 * so the row is opened as activation opens it. */
	qtkit_choose_by_screen_reader(m_tree, [this](const QModelIndex &) {
		QTreeWidgetItem *item = m_tree->currentItem();
		const QString to = item ? item->data(0, ROLE_OPEN).toString() : QString();
		/* THOSE PUT AWAY SHOWN OR FOLDED: nothing left chosen, or the next
		 * tap on the row would only take the choice away. */
		if (item && item == away_head()) {
			show_away(!away_shown());
			m_tree->clearSelection();
			return;
		}
		/* THE OPEN ONE RESTORED IS NO CHOICE (sec 1512): a refresh choosing
		 * it again looked to this path like a screen reader's tap, and
		 * every poll told the host it was opened -- on a phone dragging the
		 * reader back in after Back (fuzzypickles, inbox 20261127T0746Z). */
		if (!to.isEmpty() && to == m_restored) {
			m_restored.clear();
			return;
		}
		opened(to);
	});
	/* ONE CLICK OR TAP OPENS IT (sec 1496), and Enter: activation alone
	 * wanted a double click in most desktop styles. */
	connect(m_tree, &QTreeWidget::itemActivated, [this](QTreeWidgetItem *item, int) {
		const QString to = item ? item->data(0, ROLE_OPEN).toString() : QString();
		/* THE ACTIVATION A DOUBLE CLICK BRINGS after its first click
		 * opened it already: one act, not two. */
		if (to == m_last_open && QDateTime::currentMSecsSinceEpoch() - m_last_open_at
		                                 <= QApplication::doubleClickInterval())
			return;
		/* ASKED BEFORE THE OPENING, which the host may answer with a refresh: the
		 * row is made again and what it was is no more. */
		const bool head = item && item == away_head();
		opened(to);
		if (head)
			show_away(!away_shown());
	});
	/* A DOUBLE CLICK IS THE FIRST CLICK'S ACT and not another: it would fold
	 * those put away again as they are shown. */
	m_tree->setExpandsOnDoubleClick(false);
	/* BY ITS ARROW OR THE KEYS, as Qt has it. */
	connect(m_tree, &QTreeWidget::itemExpanded, [this](QTreeWidgetItem *item) {
		if (!m_laying && item == away_head())
			show_away(true);
	});
	connect(m_tree, &QTreeWidget::itemCollapsed, [this](QTreeWidgetItem *item) {
		if (!m_laying && item == away_head())
			show_away(false);
	});
	connect(m_tree, &QTreeWidget::itemClicked, [this](QTreeWidgetItem *item, int) {
		const QString to = item ? item->data(0, ROLE_OPEN).toString() : QString();
		const bool head = item && item == away_head();
		opened(to);
		m_last_open = to;
		m_last_open_at = QDateTime::currentMSecsSinceEpoch();
		if (head)
			show_away(!away_shown());
	});
	connect(m_refresh, &QPushButton::clicked, [this]() { refresh(); });
	/* A HOST WITH ITS OWN NEW-GROUP FORM -- fzn_new_group_view, several at
	 * once -- is told; otherwise the name is asked inline (sec 1508). */
	connect(m_new_group, &QPushButton::clicked, [this]() {
		if (m_new_group_told)
			m_new_group_told();
		else
			ask_group_name();
	});
	m_tree->setContextMenuPolicy(Qt::CustomContextMenu);
	connect(m_tree, &QTreeWidget::customContextMenuRequested, [this](const QPoint &at) {
		show_menu(m_tree->itemAt(at), m_tree->viewport()->mapToGlobal(at));
	});
	m_status->setText(tr("No conversations yet."));
	/* AN ACT's ANSWER UNDER THE ACT, sec 1731. */
	fzn_answer_near(this, m_status);
	fzn_tab_as_read(this);
}

fzn_conversations_view::~fzn_conversations_view()
{
	delete m_faces;
	delete m_rpc;
}

/* A CONVERSATION WRITTEN OUT AS TEXT, sec 1991: what was written said. */
bool fzn_conversations_view::export_to(const QString &conversation, const QString &path)
{
	return export_by(conversation, conversation.toUtf8(), path);
}

bool fzn_conversations_view::export_by(const QString &conversation, const QByteArray &who, const QString &path)
{
	QString said;
	const bool written = fzn_conversation_export(m_rpc, this, conversation, who, path, &said);

	if (!said.isEmpty())
		say(said);
	return written;
}

/* WHAT AN ACT CAME TO, said and told the host (sec 1508): a host with
 * its own controls hides this status line and still hears it. */
void fzn_conversations_view::say(const QString &line)
{
	m_status->setText(line);
	if (m_notice_told && !line.isEmpty())
		m_notice_told(line);
}

/* A ROW'S MENU at `at`, global. */
/* HOW THE CHOICES EACH CONVERSATION HAS begin in its menu. */
static QStringList choices_begin();

void fzn_conversations_view::show_menu(QTreeWidgetItem *item, const QPoint &at)
{
	int group = 0, row = 0;
	if (!place_of(m_tree, item, m_flat, &group, &row))
		return;
	QMenu menu, more(tr("More"), &menu), members(tr("Change the members"), &menu);
	QHash<QString, QMenu *> under;
	/* WHAT IS DONE NOW AND THEN IS ONE LEVEL DOWN, so that the menu is of a phone's
	 * height: who is in a group, and how this conversation is kept. The names
	 * are those `actions` gives, as they are there (sec 2159). */
	const QStringList rare = QStringList({ fzn_export_words(), tr("Clear chat"), tr("Leave the group"),
	                                       tr("Lines go") + QStringLiteral(": ") })
	                         + choices_begin();
	const QString who[] = { tr("Add a member"), tr("Remove a member"), tr("Make an admin: %1").arg(QString()),
	                        tr("Stop being an admin: %1").arg(QString()), tr("Remove: %1").arg(QString()) };
	const auto top_of = [&](const QString &a) -> QMenu * {
		for (const QString &r : rare)
			if (a.startsWith(r))
				return &more;
		for (const QString &w : who)
			if (a.startsWith(w))
				return &members;
		return &menu;
	};
	for (const QString &a : actions(group, row)) {
		/* "WHAT: WHO" UNDER A SUBMENU OF WHAT (sec 1246), and the act
		 * named in full however it was reached. */
		const int colon = a.indexOf(QStringLiteral(": "));
		QMenu *const top = top_of(a), *in = top;
		int words_at = colon > 0 ? colon + 2 : 0;
		if (colon > 0) {
			const QString what = a.left(colon);
			if (!under.contains(what))
				under.insert(what, top->addMenu(what));
			in = under.value(what);
			/* AND ONE MENU MORE UNDER "Mute", for this device alone. */
			for (const char *how : MUTE_HERE_FOR)
				if (a == QObject::tr(how)) {
					words_at = a.indexOf(QStringLiteral(": "), colon + 2) + 2;
					const QString inner = a.left(words_at);
					if (!under.contains(inner))
						under.insert(inner, in->addMenu(a.mid(colon + 2, words_at - colon - 4)));
					in = under.value(inner);
					break;
				}
		}
		/* A `&` IN A MEMBER'S NAME SHOWN, not read as a key's mark (sec 2037). */
		/* SET APART WHERE IT IS DRAWN and not in what is done: the name went out with its marks, and no
		 * member is called that. sec 2370 */
		const QString words = fzn_own_way(a.mid(words_at)).replace(QLatin1Char('&'), QStringLiteral("&&"));
		QAction *offered = in->addAction(words);
		offered->setData(a);
		/* OFFERED DISABLED, SAYING WHY, rather than refused when chosen. */
		if (!refused(a).isEmpty()) {
			offered->setEnabled(false);
			offered->setText(tr("%1 -- %2").arg(words, refused(a)));
		}
	}
	if (!members.isEmpty())
		menu.addMenu(&members);
	if (!more.isEmpty())
		menu.addMenu(&more);
	/* THE ROW THE MENU IS FOR, by its key and its kind (sec 2024): the
	 * menu's loop runs the host's polls, and a line from somebody else
	 * reorders the list under it -- "Share my location" chosen in bob's
	 * menu was for whoever stood in his place by then. Found again after,
	 * and refused, saying so, where it has gone. */
	const QString opens = item->data(0, ROLE_OPEN).toString();
	const int kind = item->data(0, ROLE_KIND).toInt();
	const QByteArray key = item->data(0, ROLE_KEY).toByteArray();
	const QHash<QString, QByteArray> drawn = m_members;
	const QString shown = item->text(0).left(item->data(0, ROLE_NAME_LEN).toInt());
	QAction *chosen = fzn_menu_exec(&menu, m_tree, at);
	if (!chosen)
		return;
	const QString action = chosen->data().toString();
	/* SAID, and told the host, as every refusal here is. */
	if (!place_of(m_tree, item_of(opens, kind, key), m_flat, &group, &row)) {
		say(tr("%1 is no longer listed.").arg(fzn_own_way(shown.isEmpty() ? opens : shown)));
		return;
	}
	m_members_drawn = drawn;
	act(group, row, action);
	m_members_drawn.clear();
}

/* WHOM A ROW IS OF, as the node takes it: a contact's key or `@` and a group's id, so that
 * an act on a row drawn a while ago, or chosen twice, is of them whatever they are called
 * by now. By its name where it has no key. */
static QString who_of(const QTreeWidgetItem *item)
{
	return QString::fromUtf8(fzn_gui_who(item->data(0, ROLE_KEY).toByteArray(), item->data(0, ROLE_KIND).toInt() == ROW_GROUP,
	                                     item->data(0, ROLE_OPEN).toString()));
}

/* THE ROW OF `key`, of `kind`, or that opens `open` where it has no key: a contact and a
 * group may share a name (sec 1496). Null where there is none now. */
QTreeWidgetItem *fzn_conversations_view::item_of(const QString &open, int kind, const QByteArray &key) const
{
	for (QTreeWidgetItemIterator it(m_tree); *it; ++it)
		if ((*it)->data(0, ROLE_KIND).toInt() == kind
		    && (fzn_gui_is_key(key) ? (*it)->data(0, ROLE_KEY).toByteArray() == key : (*it)->data(0, ROLE_OPEN).toString() == open))
			return *it;
	return nullptr;
}

/* THE KEY OF THE ROW THAT OPENS AS `open`, empty where none does. */
QByteArray fzn_conversations_view::key_of(const QString &open) const
{
	for (const row &r : m_rows)
		if (r.open == open)
			return r.key;
	return QByteArray();
}

/* OPENED, once however it was asked -- a click and the activation a
 * double click also brings are one act -- the host told, and the choice
 * kept on a desktop; on a phone the list is left, so nothing stays. */
void fzn_conversations_view::opened(const QString &to)
{
	/* LEAVING THE LIST ON A PHONE: by the host's word where it gave one
	 * (sec 1512), a phone keeping headings being no less a phone; by the
	 * flat layout otherwise. */
	const bool leaves = m_keep_chosen == 0 || (m_keep_chosen < 0 && m_flat);

	/* A HEADING IS NO CONVERSATION, sec 2202: tapped on a phone it stayed blue. */
	if (to.isEmpty() && leaves) {
		m_tree->clearSelection();
		m_tree->setCurrentItem(nullptr);
	}
	if (to.isEmpty() || !m_open)
		return;
	m_last_open.clear();
	unmark(to);
	m_open(to);
	if (leaves) {
		/* NOTHING LEFT HIGHLIGHTED once it is open on a phone, sec 1232. */
		m_tree->clearSelection();
		m_tree->setCurrentItem(nullptr);
		return;
	}
	if (to != m_chosen) {
		m_chosen = to;
		m_chosen_key = key_of(to);
		if (m_chosen_told)
			m_chosen_told(to, true);
	}
}

bool fzn_conversations_view::select(const QString &name, bool is_group)
{
	const QString to = is_group ? QStringLiteral("@") + name : name;
	QTreeWidgetItemIterator it(m_tree);

	for (; *it; ++it)
		if ((*it)->data(0, ROLE_OPEN).toString() == to) {
			/* ONE PUT AWAY AND FOLDED is the open one with no row to show it
			 * by: made current, Qt would unfold them all. */
			if ((*it)->parent() && !(*it)->parent()->isExpanded())
				m_tree->clearSelection();
			else
				m_tree->setCurrentItem(*it);
			m_chosen = to;
			m_chosen_key = key_of(to);
			return true;
		}
	return false;
}

QString fzn_conversations_view::chosen() const { return m_chosen; }

QStringList fzn_conversations_view::chosen_actions()
{
	int group = 0, row = 0;
	return place_of(m_tree, m_tree->currentItem(), m_flat, &group, &row) ? actions(group, row) : QStringList();
}

bool fzn_conversations_view::act_chosen(const QString &action)
{
	int group = 0, row = 0;
	return place_of(m_tree, m_tree->currentItem(), m_flat, &group, &row) && act(group, row, action);
}

void fzn_conversations_view::show_chosen_menu(const QPoint &at) { show_menu(m_tree->currentItem(), at); }

int fzn_conversations_view::contacts_count() const
{
	int n = 0;
	for (const row &r : m_rows)
		n += r.kind != ROW_GROUP;
	return n;
}

int fzn_conversations_view::groups_count() const
{
	int n = 0;
	for (const row &r : m_rows)
		n += r.kind == ROW_GROUP;
	return n;
}

size_t fzn_conversations_view::unread_total() const
{
	size_t n = 0;
	for (const row &r : m_rows)
		n += r.away ? 0 : r.muted ? r.named_told : r.unread ? r.unread : r.marked ? 1u : 0u;
	return n;
}

bool fzn_conversations_view::muted(const QString &to) const
{
	for (const row &r : m_rows)
		if (r.open == to)
			return r.muted || r.hushed;
	return false;
}

bool fzn_conversations_view::quiet() const { return m_quiet->quiet(); }

bool fzn_conversations_view::open_quiet() { return m_quiet->open(); }

bool fzn_conversations_view::named(const QString &to) const
{
	for (const row &r : m_rows)
		if (r.open == to)
			return r.named_told > 0 && !r.hushed;
	return false;
}

void fzn_conversations_view::find_named(const QString &words) { m_named->setText(words); }

bool fzn_conversations_view::mark(const QByteArray &key, const QString &to, int what, bool on)
{
	if (key.size() != 32
	    || fzn_rpc_mark(&m_rpc->c, what, (const uint8_t *)key.constData(), on ? 1 : 0) != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	(void)refresh();
	if (what == FZN_RPC_MARK_PINNED)
		say(on ? tr("%1 stays at the top on all your devices.").arg(fzn_own_way(to)) : tr("%1 is not kept at the top any more.").arg(fzn_own_way(to)));
	else
		say(on ? tr("%1 is marked unread on all your devices.").arg(fzn_own_way(to)) : tr("%1 is not marked unread any more.").arg(fzn_own_way(to)));
	return true;
}

/* WHETHER THIS USER IS TOLD of being named in the group of `key`, muted: defined by the
 * choices below. */
static bool told_when_named(fzn_gui_rpc *rpc, const QByteArray &key);

/* PUT AWAY, OR BROUGHT BACK, sec 2168, on every device of the user's. */
bool fzn_conversations_view::put_away(const QByteArray &key, const QString &to, bool on)
{
	if (key.size() != 32 || fzn_rpc_away(&m_rpc->c, (const uint8_t *)key.constData(), on ? 1 : 0) != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	(void)refresh();
	if (!on)
		say(tr("%1 is back in the list on all your devices.").arg(fzn_own_way(to)));
	else if (muted(to) && to.startsWith(QLatin1Char('@')) && told_when_named(m_rpc, key))
		say(tr("%1 is put away on all your devices. It is muted here, so it stays there unless a line names you.").arg(fzn_own_way(to)));
	else if (muted(to))
		say(tr("%1 is put away on all your devices. It is muted here, so it stays there whatever is said in it.").arg(fzn_own_way(to)));
	else
		say(tr("%1 is put away on all your devices, until somebody else says something in it.").arg(fzn_own_way(to)));
	return true;
}

QTreeWidgetItem *fzn_conversations_view::away_head() const
{
	QTreeWidgetItem *last = m_tree->topLevelItem(m_tree->topLevelItemCount() - 1);

	return last && last->data(0, ROLE_KIND).toInt() == ROW_AWAY ? last : nullptr;
}

bool fzn_conversations_view::away_shown() const
{
	const QTreeWidgetItem *head = away_head();

	return head && head->isExpanded();
}

/* WHAT IS PUT AWAY SHOWN, brought up to the top as it opens: the row is the
 * list's last, and what it opens would be below the screen's end. */
void fzn_conversations_view::show_away(bool shown)
{
	QTreeWidgetItem *head = away_head();

	m_away_open = shown;
	if (!head)
		return;
	m_laying = true;
	head->setExpanded(shown);
	m_laying = false;
	head->setData(0, Qt::AccessibleDescriptionRole, shown ? tr("shown below it") : tr("folded"));
	fit_columns();
	if (shown)
		m_tree->scrollToItem(head, QAbstractItemView::PositionAtTop);
}

/* LET GO AS IT IS OPENED, and only where there is one: opening asks the node
 * nothing otherwise. One that could not be let go stays marked, and said. */
void fzn_conversations_view::unmark(const QString &to, const QByteArray &key)
{
	for (row &r : m_rows)
		if ((fzn_gui_is_key(key) ? r.key == key : r.open == to) && r.marked && r.key.size() == 32) {
			if (fzn_rpc_mark(&m_rpc->c, FZN_RPC_MARK_UNREAD, (const uint8_t *)r.key.constData(), 0) != FZN_RPC_OK) {
				say(failed_words(m_rpc));
				return;
			}
			r.marked = false;
			lay_out();
			return;
		}
}

void fzn_conversations_view::mark_read(const QString &to)
{
	for (row &r : m_rows)
		if (r.open == to && r.unread) {
			r.unread = r.named = r.named_told = 0;
			lay_out();
			return;
		}
}

void fzn_conversations_view::set_controls_shown(bool shown)
{
	m_refresh->setVisible(shown);
	m_new_group->setVisible(shown);
	m_controls = shown;
	m_quiet_button->setVisible(shown && m_quiet->known());
	m_status->setVisible(shown);
	if (!shown)
		m_group_row->hide();
}

void fzn_conversations_view::set_layout(int flat)
{
	m_layout_pin = flat < 0 ? -1 : flat ? 1 : 0;
	const bool want = m_layout_pin < 0 ? fzn_phone_layout(width()) : m_layout_pin == 1;
	if (want != m_flat) {
		m_flat = want;
		apply_touch();
		let_go_unless_kept();
		lay_out();
	}
}

void fzn_conversations_view::set_keep_chosen(int keep)
{
	m_keep_chosen = keep < 0 ? -1 : keep ? 1 : 0;
	let_go_unless_kept();
}

/* A PHONE'S LAYOUT KEEPS NONE CHOSEN, turned to with one chosen as much as after opening: the
 * next refill puts a row left selected back, and that is taken for a screen reader's tap, so
 * the conversation opened by itself over whatever was in front (fuzzypickles, 20261228T1907Z). */
void fzn_conversations_view::let_go_unless_kept()
{
	if (m_keep_chosen == 1 || (m_keep_chosen < 0 && !m_flat))
		return;
	m_restored.clear();
	m_tree->clearSelection();
	m_tree->setCurrentItem(nullptr);
}

void fzn_conversations_view::ask_group_name()
{
	m_group_row->show();
	fzn_type_here(m_group_name);
}

void fzn_conversations_view::on_open(std::function<void(const QString &)> open) { m_open = open; }

void fzn_conversations_view::on_action(std::function<void(const QString &, const QString &)> act)
{
	m_act = act;
}

void fzn_conversations_view::set_now(uint32_t utc_s) { m_now = utc_s; }

void fzn_conversations_view::set_hidden_file_words(fzn_hidden_file_words_t words)
{
	m_hidden_file_words = std::move(words);
}

void fzn_conversations_view::set_badge(std::function<QString(const QString &, bool *)> badge)
{
	m_badge = badge;
}

QString fzn_conversations_view::refused(const QString &action) const { return m_refused.value(action); }

QColor fzn_conversations_view::initial_colour(const QString &name) { return fzn_face_colour(name, QByteArray()); }

QColor fzn_conversations_view::key_colour(const QByteArray &key) { return fzn_face_colour(QString(), key); }

int fzn_conversations_view::face_px() const { return fzn_face_row_px(fontMetrics(), m_flat && qtkit_touch()); }

/* EVERY CONTACT'S FACE DRAWN, and every group's, the rows left where they are: what a picture that came changes. */
void fzn_conversations_view::draw_faces()
{
	/* WHAT SOMEBODY CALLS THEMSELVES came after the lines that name them. */
	if (m_names_drawn != m_faces->names_drawn()) {
		m_names_drawn = m_faces->names_drawn();
		if (m_tree->topLevelItemCount())
			QTimer::singleShot(0, this, [this]() { (void)refresh(); });
	}
	for (QTreeWidgetItemIterator it(m_tree); *it; ++it) {
		QTreeWidgetItem *item = *it;

		if (item->data(0, ROLE_KIND).toInt() == ROW_CONTACT && item->data(0, ROLE_KEY).toByteArray().size() == 32)
			item->setIcon(0, m_faces->icon(item->text(0).left(item->data(0, ROLE_NAME_LEN).toInt()),
			                               item->data(0, ROLE_KEY).toByteArray(), face_px(), devicePixelRatioF()));
		else if (item->data(0, ROLE_KIND).toInt() == ROW_GROUP)
			item->setIcon(0, m_faces->group_icon(item->data(0, ROLE_KEY).toByteArray(), palette(), face_px(), devicePixelRatioF()));
	}
}

void fzn_conversations_view::picture_event(const QString &) { m_faces->picture_event(); }

void fzn_conversations_view::answer_binary(fzn_rpc_binary_answer_t answer, void *ctx) { m_faces->answer_binary(answer, ctx); }

/* HOW LONG A LINE HAS WAITED, in the largest unit that says it. */
static QString waited_words(uint32_t s)
{
	return s < 60u      ? QObject::tr("under a minute")
	       : s < 3600u  ? QObject::tr("%n min", nullptr, (int)(s / 60u))
	       : s < 86400u ? QObject::tr("%n h", nullptr, (int)(s / 3600u))
	                    : fzn_count_words(s / 86400u, "day", "days");
}

void fzn_conversations_view::lay_out()
{
	/* NOT UNDER A FINGER: laid out once the row pressed is let go. */
	if (m_refill && m_refill->held()) {
		m_refill->ask();
		return;
	}
	/* ONE PUT AWAY AND FOLDED is not the current one again: an act on the
	 * chosen would be on a row nobody sees. */
	const QByteArray at = m_tree->currentItem() ? m_tree->currentItem()->data(0, ROLE_KEY).toByteArray() : QByteArray();
	if (!m_away_open && m_named->text().trimmed().isEmpty() && !at.isEmpty())
		for (const row &r : std::as_const(m_rows))
			if (r.away && r.key == at)
				m_tree->selectionModel()->reset();
	/* THE KEYS STAY ON THE HEAD OF THOSE PUT AWAY, with nothing chosen:
	 * chosen again, it would look like a screen reader's tap on it. */
	if (m_tree->currentItem() && m_tree->currentItem() == away_head())
		m_tree->clearSelection();
	/* THE ROW CHOSEN, by what it opens, what is folded and the scroll, kept
	 * across the refill (sec 1225): a host refreshing on its clock does not
	 * move the person off the conversation they were about to open. */
	qtkit_keep_place place(m_tree, 0, ROLE_PLACE);
	m_laying = true;
	m_tree->clear();
	m_tree->setIconSize(QSize(face_px(), face_px()));
	QTreeWidgetItem *contacts = nullptr, *group_head = nullptr, *away = nullptr;
	size_t away_unread = 0;
	/* WHICH OF COLUMNS 1-4 HOLD ANYTHING: an empty one takes no width
	 * (sec 1517). */
	bool used[5] = { true, false, false, false, false };
	if (!m_flat) {
		contacts = new QTreeWidgetItem(m_tree, { tr("Contacts") });
		group_head = new QTreeWidgetItem(m_tree, { tr("Groups") });
		contacts->setData(0, ROLE_PLACE, QStringLiteral("\ncontacts"));
		group_head->setData(0, ROLE_PLACE, QStringLiteral("\ngroups"));
	}
	/* BY PART OF A NAME, sec 2145, offered where the list is long, and as long
	 * as something is typed there. */
	const QString named = m_named->text().trimmed();
	m_named->setVisible(m_rows.size() >= LISTED_LONG || !named.isEmpty());
	/* THOSE PUT AWAY LAST, sec 2168, under a row of their own. */
	QVector<const row *> in_order;
	for (const row &r : std::as_const(m_rows))
		if (!r.away)
			in_order << &r;
	for (const row &r : std::as_const(m_rows))
		if (r.away)
			in_order << &r;
	for (const row *each : std::as_const(in_order)) {
		const row &r = *each;
		const bool is_group = r.kind == ROW_GROUP;
		if (!named.isEmpty() && !r.name.contains(named, Qt::CaseInsensitive))
			continue;
		if (r.away && !away) {
			away = new QTreeWidgetItem(m_tree);
			away->setData(0, ROLE_KIND, ROW_AWAY);
			away->setData(0, ROLE_PLACE, QStringLiteral("\naway"));
		}
		if (r.away)
			away_unread += r.unread ? r.unread : r.marked ? 1u : 0u;
		/* MARKED UNREAD BY HAND, sec 2145: a dot where a count would stand. */
		const QString unread = r.named ? QStringLiteral("@%1").arg(r.unread)
		                       : r.unread ? QString::number(r.unread) : r.marked ? QStringLiteral("\u25cf") : QString();
		/* ONE LIST ON A PHONE, NEWEST FIRST, contacts and groups together,
		 * a group marked (fuzzypickles' 2000Z item 6). */
		const QStringList cells({ r.text, QString(), r.when, unread, r.waiting });
		QTreeWidgetItem *item = r.away  ? new QTreeWidgetItem(away, cells)
		                        : m_flat ? new QTreeWidgetItem(m_tree, cells)
		                               : new QTreeWidgetItem(is_group ? group_head : contacts, cells);
		item->setTextAlignment(2, Qt::AlignRight | Qt::AlignVCenter);
		item->setData(0, ROLE_NAME_LEN, r.name_len);
		if (is_group) {
			item->setIcon(0, m_faces->group_icon(r.key, palette(), face_px(), devicePixelRatioF()));
			if (m_flat)
				item->setData(0, Qt::AccessibleDescriptionRole, tr("a group"));
		} else if (!is_group && r.key.size() == 32) {
			/* THE PICTURE THEY CHOSE, or their initial (secs 1264, 2225). */
			item->setIcon(0, m_faces->icon(r.name, r.key, face_px(), devicePixelRatioF()));
		}
		/* THE UNREAD COUNT AS A MARK, bold in the highlight's colour, and
		 * said in words to a screen reader. */
		if (!unread.isEmpty()) {
			QFont bold = item->font(3);
			bold.setBold(true);
			item->setFont(3, bold);
			item->setForeground(3, r.away || (r.muted && !r.named_told) ? QBrush(fzn_dim(palette()))
			                                                            : palette().brush(QPalette::Highlight));
			item->setData(3, Qt::AccessibleTextRole,
			              r.named    ? tr("%n unread, and you were named", nullptr, (int)r.unread)
			              : r.unread ? tr("%n unread", nullptr, (int)r.unread)
			                         : tr("marked unread"));
		}
		/* AND THE HOST'S BADGE for a contact, dimmed when stale. */
		if (r.kind == ROW_CONTACT && m_badge) {
			bool stale = false;
			const QString badge = m_badge(r.name, &stale);
			item->setText(1, badge);
			if (stale)
				item->setForeground(1, fzn_dim(palette()));
		}
		for (int c = 1; c < 5; c++)
			used[c] = used[c] || !item->text(c).isEmpty();
		item->setData(0, ROLE_OPEN, r.open);
		item->setData(0, ROLE_PLACE, r.open);
		item->setData(0, ROLE_KIND, r.kind);
		item->setData(0, ROLE_KEY, r.key);
		item->setData(0, ROLE_STANDING, r.standing);
	}
	/* HOW MANY, and what is unread among them, dimmed as it asks for nothing;
	 * shown while a name is looked for, as one of them may be it. */
	if (away) {
		away->setText(0, tr("Put away (%1)").arg(away->childCount()));
		away->setData(0, Qt::AccessibleDescriptionRole, m_away_open || !named.isEmpty() ? tr("shown below it") : tr("folded"));
		if (away_unread) {
			away->setText(3, QString::number(away_unread));
			away->setTextAlignment(3, Qt::AlignLeft | Qt::AlignVCenter);
			away->setForeground(3, fzn_dim(palette()));
			away->setData(3, Qt::AccessibleTextRole, tr("%n unread", nullptr, (int)away_unread));
			used[3] = true;
		}
	}
	for (int c = 1; c < 5; c++)
		m_tree->setColumnHidden(c, !used[c]);
	if (contacts) {
		contacts->setExpanded(true);
		group_head->setExpanded(true);
	}
	place.restore();
	/* WHAT IS LOOKED FOR IS SHOWN, whatever was folded; and those put away
	 * as the person last had them. */
	if (away)
		away->setExpanded(m_away_open || !named.isEmpty());
	if (contacts && !named.isEmpty()) {
		contacts->setExpanded(true);
		group_head->setExpanded(true);
	}
	m_laying = false;
	fit_columns();
	/* THE OPEN ONE STAYS CHOSEN on a desktop, whatever was under the
	 * pointer before the refill. */
	/* MARKED AS RESTORED, so the select the restore causes -- queued to
	 * the accessible path -- is not taken for a tap (sec 1512). */
	const bool keep = (m_keep_chosen == 1 || (m_keep_chosen < 0 && !m_flat)) && !m_chosen.isEmpty();
	if (keep)
		m_restored = m_chosen;
	if (keep)
		(void)select(m_chosen.startsWith(QLatin1Char('@')) ? m_chosen.mid(1) : m_chosen, m_chosen.startsWith(QLatin1Char('@')));
}

bool fzn_conversations_view::eventFilter(QObject *watched, QEvent *event)
{
	if (watched == m_tree->viewport() && event->type() == QEvent::Resize)
		fit_columns();
	return QWidget::eventFilter(watched, event);
}

/* THE NAME WHOLE BEFORE ANYTHING ELSE IS CUT, sec 1517: column 0 is given
 * what its widest name needs -- with the indent, the icon and the style's
 * margins -- and the rest share what is left, in the order a person
 * needs them: the unread count, when, the host's badge, and last how long
 * a line has waited, each cut if it must be. The text cut stays whole on
 * the item, for a screen reader. */
void fzn_conversations_view::fit_columns()
{
	const QFontMetrics fm(m_tree->font());
	const int avail = m_tree->viewport()->width();
	const int margin = 2 * (m_tree->style()->pixelMetric(QStyle::PM_FocusFrameHMargin, nullptr, m_tree) + 1) + 4;
	int need = 0;

	for (QTreeWidgetItemIterator it(m_tree); *it; ++it) {
		const QTreeWidgetItem *item = *it;
		/* WHAT IS FOLDED takes no room from what is shown. */
		if (item->parent() && !item->parent()->isExpanded())
			continue;
		const int len = item->data(0, ROLE_NAME_LEN).toInt();
		const QString name = len > 0 ? item->text(0).left(len) : item->text(0);
		int depth = m_tree->rootIsDecorated() ? 1 : 0;
		for (const QTreeWidgetItem *p = item->parent(); p; p = p->parent())
			depth++;
		const int w = depth * m_tree->indentation() + (item->icon(0).isNull() ? 0 : m_tree->iconSize().width() + 4)
		              + fm.horizontalAdvance(name) + margin;
		need = std::max(need, w);
	}
	/* A NAME NO PANE COULD HOLD still leaves the count room. */
	need = std::min(need, avail - fm.horizontalAdvance(QStringLiteral("999")) - margin);
	int rest = avail - need;
	for (int c : { 3, 2, 1, 4 }) {
		if (m_tree->isColumnHidden(c))
			continue;
		int want = 0;
		for (QTreeWidgetItemIterator it(m_tree); *it; ++it)
			if (!(*it)->text(c).isEmpty() && (!(*it)->parent() || (*it)->parent()->isExpanded()))
				want = std::max(want, QFontMetrics((*it)->font(c)).horizontalAdvance((*it)->text(c)) + margin);
		/* WHEN, WHOLE OR NOT AT ALL, sec 2370: with large letters it was cut to "23...", which
		 * says nothing and takes the room of the line beside it. */
		const int w = c == 2 && want > rest ? 0 : std::max(0, std::min(want, rest));
		m_tree->header()->resizeSection(c, w);
		rest -= w;
	}
}

void fzn_conversations_view::resizeEvent(QResizeEvent *event)
{
	QWidget::resizeEvent(event);
	const bool flat = m_layout_pin < 0 ? fzn_phone_layout(event->size().width()) : m_layout_pin == 1;
	if (flat != m_flat) {
		m_flat = flat;
		apply_touch();
		let_go_unless_kept();
		lay_out();
	}
}

bool fzn_conversations_view::hours_turned()
{
	QByteArray rows(64 * 24, '\0');
	QSet<QByteArray> now;
	size_t found = 0;

	if (!m_quiet->known())
		return false;
	int got = fzn_rpc_muted_list(&m_rpc->c, reinterpret_cast<uint8_t(*)[24]>(rows.data()), (size_t)rows.size() / 24u, &found);
	if (got == FZN_RPC_OK && found > (size_t)rows.size() / 24u) {
		rows.resize((int)found * 24);
		got = fzn_rpc_muted_list(&m_rpc->c, reinterpret_cast<uint8_t(*)[24]>(rows.data()), found, &found);
	}
	if (got != FZN_RPC_OK)
		return false;
	for (size_t i = 0; i < found && i < (size_t)rows.size() / 24u; i++)
		now << rows.mid((int)i * 24, 24);
	return now != m_kept_quiet && refresh();
}

/* A FINGER'S TARGETS on a phone, as the conversation's pages have them. */
void fzn_conversations_view::apply_touch()
{
	const int px = m_flat && qtkit_finger() ? FZN_NOTICE_LINE_TOUCH_PX : 0;

	m_quiet->set_least_height(px);
	m_later->set_least_height(px);
}

bool fzn_conversations_view::flat() const { return m_flat; }

/* NO NAME IS BOTH A CONTACT'S AND A GROUP'S, as this list shows them (sec
 * 1513, fuzzypickles' rule "No name is both"): a group named as a contact
 * is refused, asked of the node so a contact another host named counts. */
static bool contact_called(struct fzn_gui_rpc *rpc, const QString &name)
{
	fzn_rpc_peer_list_resp_t peers;
	bool taken = false;

	memset(&peers, 0, sizeof(peers));
	if (fzn_rpc_peer_list(&rpc->c, &peers) == FZN_RPC_OK)
		for (size_t i = 0; i < peers.count && !taken; i++)
			taken = QString::fromUtf8(peers.entries[i].name, (int)peers.entries[i].name_len) == name;
	free(peers.entries);
	return taken;
}

bool fzn_conversations_view::create_group(const QString &name)
{
	const QByteArray n = name.trimmed().toUtf8();
	fzn_rpc_group_create_resp_t out;

	if (n.isEmpty()) {
		say(tr("Name the group."));
		return false;
	}
	if (contact_called(m_rpc, name.trimmed())) {
		say(tr("A contact is already called %1; name the group otherwise.").arg(fzn_own_way(name.trimmed())));
		return false;
	}
	/* ASKED AGAIN after no answer under the id it went under, sec 2027:
	 * the node answers the group it made, where the name alone was refused
	 * as held by the group the first ask made. */
	const uint8_t *asked = m_unanswered.id_for(&m_rpc->c, n);
	const int rc = asked ? fzn_rpc_group_create_asked(&m_rpc->c, n.constData(), (size_t)n.size(), asked, &out)
	                     : m_rpc->c.error_code;
	m_unanswered.after(rc);
	if (rc != FZN_RPC_OK) {
		say(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		return false;
	}
	refresh();
	say(tr("Made the group %1; add its members from its menu.").arg(fzn_own_way(name.trimmed())));
	return true;
}

bool fzn_conversations_view::refresh()
{
	m_faces->look();
	const uint32_t now = m_now ? m_now : (uint32_t)time(NULL);
	size_t room = m_room ? m_room : CONVERSATIONS_FIRST;
	auto *newest = (fzn_rpc_newest_entry_t *)calloc(room, sizeof(fzn_rpc_newest_entry_t));
	auto *unread = (fzn_rpc_unread_entry_t *)calloc(room, sizeof(fzn_rpc_unread_entry_t));
	fzn_rpc_peer_list_resp_t peers;
	fzn_rpc_group_list_resp_t groups;
	size_t n = 0, total = 0, n_unread = 0, unread_total = 0, i;
	int listed = 0;

	memset(&peers, 0, sizeof peers);
	memset(&groups, 0, sizeof groups);
	/* AS MANY AS THERE ARE, sec 1496: room for what the last refresh found,
	 * and grown to the total once if there are more -- where a cap of
	 * 8192 hid every conversation past it. */
	if (newest && unread && fzn_rpc_newest_all(&m_rpc->c, newest, room, &n, &total) == FZN_RPC_OK
	    && fzn_rpc_unread_all(&m_rpc->c, unread, room, &n_unread, &unread_total) == FZN_RPC_OK) {
		listed = 1;
		if (total > room || unread_total > room) {
			room = qMax(total, unread_total);
			free(newest);
			free(unread);
			newest = (fzn_rpc_newest_entry_t *)calloc(room, sizeof(fzn_rpc_newest_entry_t));
			unread = (fzn_rpc_unread_entry_t *)calloc(room, sizeof(fzn_rpc_unread_entry_t));
			listed = newest && unread
			         && fzn_rpc_newest_all(&m_rpc->c, newest, room, &n, &total) == FZN_RPC_OK
			         && fzn_rpc_unread_all(&m_rpc->c, unread, room, &n_unread, &unread_total) == FZN_RPC_OK;
		}
		m_room = room;
	}
	if (!newest || !unread || !listed
	    || fzn_rpc_peer_list(&m_rpc->c, &peers) != FZN_RPC_OK
	    || fzn_rpc_group_list(&m_rpc->c, &groups) != FZN_RPC_OK) {
		m_status->setText(newest && unread ? failed_words(m_rpc) : tr("No room to list them."));
		const bool answered = m_rpc->c.answered;
		free(newest);
		free(unread);
		free(peers.entries);
		free(groups.entries);
		return answered;
	}
	/* NAMES AND COUNTS BY KEY: a contact's root key, a group's id. */
	QHash<QByteArray, QString> contact_name, group_name, standing;
	QHash<QByteArray, size_t> counts;
	for (i = 0; i < peers.count; i++) {
		const QByteArray key((const char *)peers.entries[i].root_pubkey, 32);
		contact_name.insert(key, QString::fromUtf8(peers.entries[i].name, (int)peers.entries[i].name_len));
		/* A CONTACT NO LONGER ACTIVE, sec 1499: still listed, with its
		 * lines, but nothing is sent to it, and its menu says why. */
		switch (peers.entries[i].state) {
		case FZN_RPC_CONTACT_SUSPENDED:
			standing.insert(key, tr("removed on another of your devices"));
			break;
		case FZN_RPC_CONTACT_RETIRED:
			standing.insert(key, tr("no longer a contact"));
			break;
		case FZN_RPC_CONTACT_ABSENT:
			standing.insert(key, tr("held only by devices since revoked"));
			break;
		default:
			break;
		}
	}
	for (i = 0; i < groups.count; i++)
		group_name.insert(QByteArray((const char *)groups.entries[i].chat_id, 32),
		                  QString::fromUtf8(groups.entries[i].name, (int)groups.entries[i].name_len));
	for (i = 0; i < n_unread; i++)
		counts.insert(QByteArray((const char *)unread[i].key, 32), unread[i].count);
	/* LINES NOBODY HAS YET, sec 1501: by contact, the oldest one's time --
	 * this user's own lines to contacts not delivered. A node that cannot
	 * say leaves the rows unmarked rather than the list unshown. */
	QHash<QString, uint32_t> oldest;
	{
		auto *pending = (fzn_rpc_delivery_list_resp_t *)calloc(1, sizeof(fzn_rpc_delivery_list_resp_t));
		if (pending && fzn_rpc_delivery_list(&m_rpc->c, pending) == FZN_RPC_OK)
			for (i = 0; i < pending->count; i++) {
				const fzn_rpc_delivery_entry_t *d = &pending->entries[i];
				const QString who = QString::fromUtf8(d->peer_name, (int)d->peer_name_len);
				if (d->delivered)
					continue;
				if (!oldest.contains(who) || d->first_sent < oldest.value(who))
					oldest.insert(who, (uint32_t)d->first_sent);
			}
		free(pending);
	}

	/* WHERE THIS USER IS NAMED, sec 2156: one ask, of the lines unread; a node
	 * from before it says nothing, and nobody was. */
	QHash<QByteArray, QPair<size_t, size_t>> names_me;
	{
		QVector<fzn_rpc_naming_line_t> named(32);
		size_t found = 0;
		int rc = fzn_rpc_naming_lines(&m_rpc->c, named.data(), (size_t)named.size(), &found);
		if (rc == FZN_RPC_OK && found > (size_t)named.size()) {
			named.resize((int)found);
			rc = fzn_rpc_naming_lines(&m_rpc->c, named.data(), (size_t)named.size(), &found);
		}
		if (rc == FZN_RPC_OK)
			for (size_t k = 0; k < found && k < (size_t)named.size(); k++) {
				QPair<size_t, size_t> &of = names_me[QByteArray((const char *)named[(int)k].key, 32)];
				of.first++;
				of.second += named[(int)k].tell != 0;
			}
	}

	/* WHAT WAITS TO BE SENT, AND WHAT IS MUTED, sec 1766: one ask each, however
	 * many rows, and a node that has no such list has none of either. */
	QHash<QString, QString> drafts;
	QSet<QByteArray> pins, marks, aways, here, hushed, through;
	QHash<QByteArray, uint32_t> mutes;
	{
		/* ROOM FOR AS MANY AS THERE ARE: asked again, once, where the first
		 * ask found more. */
		QVector<fzn_rpc_draft_row_t> waits(16);
		QVector<uint8_t> muted_keys(24 * 16);
		size_t found = 0;
		int rc = fzn_rpc_draft_list(&m_rpc->c, waits.data(), (size_t)waits.size(), &found);
		if (rc == FZN_RPC_OK && found > (size_t)waits.size()) {
			waits.resize((int)found);
			rc = fzn_rpc_draft_list(&m_rpc->c, waits.data(), (size_t)waits.size(), &found);
		}
		QHash<QString, int> files;
		if (rc == FZN_RPC_OK)
			for (size_t k = 0; k < found && k < (size_t)waits.size(); k++) {
				const QByteArray place(waits[(int)k].place, (int)waits[(int)k].place_len);
				/* FILES CHOSEN AND NOT SENT, sec 2320, wait as words do. */
				if (place.startsWith(FZN_STAGED_PLACE)) {
					QVector<fzn_staged_file> paths;

					(void)fzn_staged_read(&m_rpc->c, QByteArray::fromHex(place.mid((int)strlen(FZN_STAGED_PLACE))), &paths);
					if (!paths.isEmpty())
						files.insert(QString::fromUtf8(place.mid((int)strlen(FZN_STAGED_PLACE))), (int)paths.size());
				}
				char text[256];
				size_t len = 0;
				if (!place.startsWith("chat/"))
					continue;
				const int got = fzn_rpc_draft_get(&m_rpc->c, place.constData(), (size_t)place.size(), text,
				                                  sizeof text, &len);
				/* AN EMPTY ONE IS NONE (sec 2079): a draft of nothing, or of
				 * spaces and line ends only, read "bob -- Draft:" in the
				 * list, though nothing waited to be sent. */
				const QString words = got == FZN_RPC_OK ? said(text, len) : QString();
				if (got == FZN_RPC_OK && words.trimmed().isEmpty())
					continue;
				/* A LONG ONE IS MARKED without its words. */
				drafts.insert(QString::fromUtf8(place.mid(5)), words);
			}
		for (auto it = files.cbegin(); it != files.cend(); ++it)
			if (!drafts.contains(it.key()))
				drafts.insert(it.key(), tr("%n file(s)", nullptr, it.value()));
		/* AND WHAT IS KEPT AT THE TOP OR MARKED UNREAD, sec 2145, alike. */
		static constexpr int AWAY = -1, MUTED_HERE = -2, KEPT_QUIET = -3;
		auto keys_of = [&](int which, QSet<QByteArray> *out) {
			auto ask = [&]() {
				auto *into = reinterpret_cast<uint8_t(*)[24]>(muted_keys.data());
				const size_t room = (size_t)muted_keys.size() / 24u;

				return which == AWAY         ? fzn_rpc_away_list(&m_rpc->c, into, room, &found)
				       : which == MUTED_HERE ? fzn_rpc_muted_here_list(&m_rpc->c, into, room, &found)
				       : which == KEPT_QUIET ? fzn_rpc_muted_list(&m_rpc->c, into, room, &found)
				                             : fzn_rpc_marked_list(&m_rpc->c, which, into, room, &found);
			};
			int got = ask();

			if (got == FZN_RPC_OK && found > (size_t)muted_keys.size() / 24u) {
				muted_keys.resize((int)found * 24);
				got = ask();
			}
			if (got == FZN_RPC_OK)
				for (size_t k = 0; k < found && k < (size_t)muted_keys.size() / 24u; k++)
					out->insert(QByteArray((const char *)muted_keys.constData() + 24 * k, 24));
			return got == FZN_RPC_OK;
		};
		/* EACH MUTE WITH WHAT IS LEFT OF IT, sec 2153. */
		QVector<fzn_rpc_mute_row_t> muted(16);
		int got = fzn_rpc_mutes_list(&m_rpc->c, muted.data(), (size_t)muted.size(), &found);
		if (got == FZN_RPC_OK && found > (size_t)muted.size()) {
			muted.resize((int)found);
			got = fzn_rpc_mutes_list(&m_rpc->c, muted.data(), (size_t)muted.size(), &found);
		}
		if (got == FZN_RPC_OK)
			for (size_t k = 0; k < found && k < (size_t)muted.size(); k++)
				mutes.insert(QByteArray((const char *)muted[(int)k].key, 24), muted[(int)k].left_s);
		/* WHICH OF THEM ON THIS DEVICE ALONE, sec 2180; a node of before it does not say. */
		if (!mutes.isEmpty())
			keys_of(MUTED_HERE, &here);
		keys_of(FZN_RPC_MARK_PINNED, &pins);
		keys_of(FZN_RPC_MARK_UNREAD, &marks);
		/* AND WHAT IS PUT AWAY, sec 2168: not offered of a node that cannot. */
		m_can_put_away = keys_of(AWAY, &aways);
		/* AND WHAT DO NOT DISTURB KEEPS QUIET, sec 2288, everybody or one in its own hours:
		 * named with the muted, which is how a program that only notifies follows it. */
		(void)m_blocked->read(m_rpc);
		m_quiet->set_now(m_now);
		if (m_quiet->read()) {
			keys_of(KEPT_QUIET, &hushed);
			keys_of(FZN_RPC_MARK_THROUGH, &through);
			m_kept_quiet = hushed;
		}
		m_quiet_button->setVisible(m_controls && m_quiet->known());
	}
	/* WHO IS TYPING TO THIS USER NOW, sec 1785: one ask, as many as there are;
	 * a node from before it says nothing, and nobody is. A host that refreshes
	 * on `event typing` shows it at once. */
	/* WHOM THIS USER ASKED AND WHO HAS NOT ANSWERED (fuzzypickles' Android
	 * walk, item 5): such a conversation read "nothing said yet", as one
	 * with a contact who had approved. A node of before it says nothing. */
	QHash<QByteArray, quint64> waiting; /* until when they may answer */
	{
		fzn_rpc_contact_asked_list_resp_t asked;
		memset(&asked, 0, sizeof asked);
		if (fzn_rpc_contact_asked_list(&m_rpc->c, &asked) == FZN_RPC_OK)
			for (size_t k = 0; k < asked.count; k++)
				waiting.insert(QByteArray((const char *)asked.entries[k].root_pubkey, 32), asked.entries[k].expires_at);
		fzn_rpc_contact_asked_list_release(&asked);
	}
	QSet<QByteArray> typing;
	{
		QVector<std::array<uint8_t, 32>> keys(8);
		size_t found = 0;
		auto into = [&keys]() { return reinterpret_cast<uint8_t(*)[32]>(keys.data()); };
		int rc = fzn_rpc_typing_list(&m_rpc->c, into(), (size_t)keys.size(), &found);
		if (rc == FZN_RPC_OK && found > (size_t)keys.size()) {
			keys.resize((int)found);
			rc = fzn_rpc_typing_list(&m_rpc->c, into(), (size_t)keys.size(), &found);
		}
		if (rc == FZN_RPC_OK)
			for (size_t k = 0; k < found && k < (size_t)keys.size(); k++)
				typing.insert(QByteArray((const char *)keys[(int)k].data(), 32));
	}
	/* AND EACH GROUP somebody is typing in, sec 1796, by its id: one more ask. */
	{
		QVector<std::array<uint8_t, 32>> ids(8);
		size_t found = 0;
		auto into = [&ids]() { return reinterpret_cast<uint8_t(*)[32]>(ids.data()); };
		int rc = fzn_rpc_typing_groups_list(&m_rpc->c, into(), (size_t)ids.size(), &found);
		if (rc == FZN_RPC_OK && found > (size_t)ids.size()) {
			ids.resize((int)found);
			rc = fzn_rpc_typing_groups_list(&m_rpc->c, into(), (size_t)ids.size(), &found);
		}
		if (rc == FZN_RPC_OK)
			for (size_t k = 0; k < found && k < (size_t)ids.size(); k++)
				typing.insert(QByteArray((const char *)ids[(int)k].data(), 32));
	}

	/* THE ROWS AS READ, laid out for the width they are shown at (sec
	 * 1245): under headings on a desktop, one list on a phone. */
	m_rows.clear();
	QStringList let_through;
	/* HOW MANY GO BY EACH NAME, counted once and only for a draft's sake. */
	QHash<QString, int> called;
	if (!drafts.isEmpty()) {
		for (const QString &name : std::as_const(contact_name))
			called[name]++;
		for (const QString &name : std::as_const(group_name))
			called[QLatin1Char('@') + name]++;
	}
	for (i = 0; i < n; i++) {
		const fzn_rpc_newest_entry_t *e = &newest[i];
		QByteArray key((const char *)e->key, 32);
		const bool is_group = group_name.contains(key);
		/* A CONVERSATION WITH NOBODY NAMED FOR IT -- a contact since removed
		 * -- is shown and opened by its key. */
		QString name = is_group ? group_name.value(key)
		               : contact_name.value(key, QString::fromLatin1(key.toHex()));
		row r;
		r.name = name;
		const QString shown_name = said(name.toUtf8().constData(), (size_t)name.toUtf8().size());
		r.text = QStringLiteral("%1 -- %2").arg(shown_name, line_words(e, m_hidden_file_words, *m_faces, *m_blocked));
		if (e->kind == FZN_RPC_NEWEST_NONE && !is_group && waiting.contains(key))
			r.text = QStringLiteral("%1 -- %2").arg(shown_name, waiting.value(key) && waiting.value(key) < (quint64)now ? tr("no answer came")
			                                                                                                        : tr("waiting for them to answer"));
		r.name_len = shown_name.size();
		r.muted = mutes.contains(key.left(24));
		r.muted_left = mutes.value(key.left(24));
		r.muted_here = here.contains(key.left(24));
		r.hushed = !r.muted && hushed.contains(key.left(24));
		if (through.contains(key.left(24)))
			let_through << shown_name;
		r.pinned = pins.contains(key.left(24));
		r.marked = marks.contains(key.left(24));
		r.away = aways.contains(key.left(24));
		r.when = e->stime_ms ? when_words(now, e->stime_ms) : QString();
		r.unread = counts.value(key, 0);
		r.named = names_me.value(key).first;
		r.named_told = names_me.value(key).second;
		r.open = is_group ? QStringLiteral("@") + name : name;
		/* WHAT IS BEING WRITTEN there stands before what was last said, as it
		 * is the person's own next word. */
		/* KEPT BY THE KEY, sec 2162, or by the name where an older build kept
		 * it and nobody else has that name. */
		QString kept = QString::fromLatin1(key.toHex());
		if (!drafts.contains(kept) && called.value(r.open) == 1)
			kept = r.open;
		r.draft = drafts.contains(kept);
		if (r.draft)
			r.text = QStringLiteral("%1 -- %2").arg(shown_name, drafts.value(kept).isEmpty()
			                                                            ? tr("Draft")
			                                                            : tr("Draft: %1").arg(fzn_own_way(drafts.value(kept))));
		/* AND THEY ARE TYPING, before both: what comes next is theirs. */
		if (typing.contains(key))
			r.text = QStringLiteral("%1 -- %2").arg(shown_name, tr("typing..."));
		r.key = key;
		r.kind = is_group ? ROW_GROUP : contact_name.contains(key) ? ROW_CONTACT : ROW_UNNAMED;
		r.stime_ms = e->stime_ms;
		r.standing = standing.value(key);
		if (r.kind == ROW_CONTACT && oldest.contains(name))
			r.waiting = tr("not delivered, %1").arg(waited_words(now > oldest.value(name) ? now - oldest.value(name) : 0u));
		else if (r.muted)
			r.waiting = mute_words(now, r.muted_left, r.muted_here);
		/* BY ITS OWN HOURS: said of each only where the strip does not say it of all. */
		else if (r.hushed && !m_quiet->quiet())
			r.waiting = tr("quiet now");
		/* WHY IT STANDS THERE, out of its time's order. */
		if (r.pinned)
			r.waiting = r.waiting.isEmpty() ? tr("pinned") : tr("%1, pinned").arg(r.waiting);
		m_rows.append(r);
	}
	/* WHAT WAITS FOR ITS TIME, AND WHAT WAS NOT SENT, of every one, sec 2186. */
	m_later->set_now_ms((qint64)m_now * 1000);
	m_later->set_hidden_file_words(m_hidden_file_words);
	(void)m_later->read(QByteArray());
	m_quiet->set_through(let_through);
	/* ASKED AGAIN AS THE FIRST MUTE ENDS, or the quiet hours begin or end, so that its row and a host's count
	 * are right at once though nothing else happens. */
	{
		uint32_t soonest = m_quiet->changes_in();

		for (const uint32_t left : mutes)
			if (left && (!soonest || left < soonest))
				soonest = left;
		if (soonest)
			m_mute_ends->start((int)qMin(soonest, 86400u) * 1000 + 500);
		else
			m_mute_ends->stop();
	}
	/* NEWEST FIRST BY THE VIEW'S OWN ORDER (sec 1496), not the node's, after
	 * those kept at the top (sec 2145). */
	std::stable_sort(m_rows.begin(), m_rows.end(), [](const row &a, const row &b) {
		return a.pinned != b.pinned ? a.pinned : a.stime_ms > b.stime_ms;
	});
	/* THE OPEN ONE UNDER ANOTHER NAME, sec 2142: a group an admin renamed is
	 * the same conversation, and stays the one chosen. */
	if (!m_chosen.isEmpty()) {
		QString same;
		bool still = false;

		for (const row &r : m_rows) {
			if (r.open == m_chosen) {
				still = true;
				m_chosen_key = r.key;
			} else if (r.kind == ROW_GROUP && !m_chosen_key.isEmpty() && r.key == m_chosen_key) {
				same = r.open;
			}
		}
		if (!still && !same.isEmpty()) {
			m_chosen = same;
			if (m_chosen_told)
				m_chosen_told(same, false);
		}
	}
	lay_out();
	/* THE OPEN ONE GONE -- a group left, a contact removed -- the host
	 * told, as a rebuild's doing rather than a person's. */
	if (!m_chosen.isEmpty()) {
		bool still = false;
		for (const row &r : m_rows)
			still |= r.open == m_chosen;
		if (!still) {
			m_chosen.clear();
			m_chosen_key.clear();
			if (m_chosen_told)
				m_chosen_told(QString(), false);
		}
	}
	/* THE STATUS IS THE REFRESH'S, not the layout's: laid out again at
	 * another width, the list keeps whatever was last said of it. */
	m_status->setText(!n ? tr("No conversations yet.")
	                  : total > n ? tr("%1 of %2 conversations shown.").arg(n).arg(total)
	                              : QString());
	free(newest);
	free(unread);
	free(peers.entries);
	free(groups.entries);
	return true;
}

bool fzn_conversations_view::open(int group, int row)
{
	QTreeWidgetItem *item = row_item(group, row);
	const QString to = item ? item->data(0, ROLE_OPEN).toString() : QString();
	if (to.isEmpty() || !m_open)
		return false;
	m_tree->setCurrentItem(item);
	opened(to);
	return true;
}

QStringList fzn_conversations_view::shown() const
{
	/* THE ROW AS READ ALOUD, its columns in order: who and the line, the
	 * badge, when, and how many are unread -- and, flat, a group said so. */
	auto said_row = [this](const QTreeWidgetItem *r) {
		QString line = QStringLiteral("  ") + r->text(0);
		if (m_flat && r->data(0, ROLE_KIND).toInt() == ROW_GROUP)
			line += tr(" (group)");
		if (!r->text(1).isEmpty())
			line += QStringLiteral(" [") + r->text(1) + QLatin1Char(']');
		if (!r->text(2).isEmpty())
			line += QStringLiteral(" -- ") + r->text(2);
		if (!r->text(3).isEmpty())
			line += tr(" (%1 unread)").arg(r->text(3));
		if (!r->text(4).isEmpty())
			line += QStringLiteral(" {") + r->text(4) + QLatin1Char('}');
		return line;
	};
	QStringList out;
	for (int i = 0; i < m_tree->topLevelItemCount(); i++) {
		QTreeWidgetItem *h = m_tree->topLevelItem(i);
		/* THOSE PUT AWAY, only while they are shown. */
		if (h == away_head()) {
			out << h->text(0) + (h->text(3).isEmpty() ? QString() : tr(" (%1 unread)").arg(h->text(3)));
			for (int k = 0; h->isExpanded() && k < h->childCount(); k++)
				out << said_row(h->child(k));
			continue;
		}
		if (m_flat) {
			out << said_row(h);
			continue;
		}
		out << h->text(0);
		for (int k = 0; k < h->childCount(); k++)
			out << said_row(h->child(k));
	}
	return out;
}

QString fzn_conversations_view::status() const { return m_status->text(); }

QTreeWidgetItem *fzn_conversations_view::row_item(int group, int row) const
{
	if (row < 0)
		return nullptr;
	if (group == 2)
		return away_head() ? away_head()->child(row) : nullptr;
	/* FLAT, the `row`th of its kind as shown: contacts (0) or groups (1). */
	if (m_flat) {
		for (int i = 0, k = 0; i < m_tree->topLevelItemCount(); i++) {
			QTreeWidgetItem *item = m_tree->topLevelItem(i);
			if (item != away_head() && (item->data(0, ROLE_KIND).toInt() == ROW_GROUP) == (group == 1) && k++ == row)
				return item;
		}
		return nullptr;
	}
	QTreeWidgetItem *head = m_tree->topLevelItem(group);
	return head ? head->child(row) : nullptr;
}

/* WHETHER THIS USER'S LOCATION IS SHARED WITH A CONTACT: asked when its
 * menu opens rather than with every refresh, since it costs a listing of
 * who holds the stream. 1, 0, or -1 when the node could not say. */
int fzn_conversations_view::sharing(const QString &contact, const QByteArray &key)
{
	fzn_rpc_peer_list_resp_t peers;
	int on = -1;
	memset(&peers, 0, sizeof peers);
	/* THE GRANTS UNREAD ARE NOT NONE (sec 2024): neither share nor stop
	 * offered, and said why. */
	if (fzn_rpc_peer_list(&m_rpc->c, &peers) == FZN_RPC_OK && fzn_rpc_peer_shares(&m_rpc->c, &peers) == FZN_RPC_OK) {
		for (size_t i = 0; i < peers.count; i++)
			if (fzn_gui_is_key(key) ? !memcmp(peers.entries[i].root_pubkey, key.constData(), 32)
			                : QString::fromUtf8(peers.entries[i].name, (int)peers.entries[i].name_len) == contact)
				on = peers.entries[i].share_location ? 1 : 0;
	} else {
		say(failed_words(m_rpc));
	}
	free(peers.entries);
	return on;
}

bool fzn_conversations_view::callable(const QString &group, QStringList *who)
{
	fzn_rpc_group_show_resp_t members;
	QByteArray name = group.toUtf8();
	memset(&members, 0, sizeof members);
	who->clear();
	if (fzn_rpc_group_members(&m_rpc->c, name.constData(), (size_t)name.size(), &members) != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		free(members.members);
		return false;
	}
	for (size_t i = 0; i < members.member_count; i++)
		if (members.members[i].name_len)
			*who << QString::fromUtf8(members.members[i].name, (int)members.members[i].name_len);
	free(members.members);
	return true;
}

QStringList fzn_conversations_view::actions(int group, int row)
{
	QTreeWidgetItem *item = row_item(group, row);
	const int kind = item ? item->data(0, ROLE_KIND).toInt() : 0;
	m_refused.clear();
	if (kind == ROW_GROUP) {
		/* CALL EVERYONE OFFERED DISABLED, SAYING WHY, sec 1232: nobody to
		 * call yet -- not offered and then refused. The node rings the
		 * group's members itself (sec 1984), so no count of names bounds it. */
		QStringList who;
		if (callable(who_of(item).mid(1), &who) && who.isEmpty())
			m_refused.insert(tr("Call everyone"), tr("nobody else to call yet"));
		QStringList out({ tr("Send a file..."), tr("Call everyone"), tr("Members and admins...") });
		/* WRITTEN OUT AS TEXT, sec 1991. */
		out << fzn_export_words();
		members_menu(who_of(item).mid(1), &out);
		read_marks_menu(item->data(0, ROLE_KEY).toByteArray(), &out);
		out << tr("Clear chat");
		return out;
	}
	if (kind != ROW_CONTACT)
		return {}; /* nobody to name: a contact since removed */
	QStringList out({ tr("Send a file..."), tr("Call"), tr("Video call") });
	/* NOT ACTIVE, sec 1499: sending, calling and sharing offered disabled,
	 * saying why, rather than as if ordinary and refused by the node. */
	const QString standing = item->data(0, ROLE_STANDING).toString();
	if (!standing.isEmpty()) {
		for (const QString &a : out)
			m_refused.insert(a, standing);
		/* WHAT WAS SAID IS STILL HERE to write out, whoever they are now. */
		out << fzn_export_words();
		read_marks_menu(item->data(0, ROLE_KEY).toByteArray(), &out);
		out << tr("Clear chat");
		return out;
	}
	const int on = sharing(item->data(0, ROLE_OPEN).toString(), item->data(0, ROLE_KEY).toByteArray());
	if (on == 0)
		out << tr("Share my location: exactly") << tr("Share my location: within a kilometre")
		    << tr("Share my location: within ten kilometres");
	else if (on == 1)
		out << tr("Stop sharing my location");
	if (m_check_told)
		out << tr("Is it really them?");
	out << fzn_export_words();
	read_marks_menu(item->data(0, ROLE_KEY).toByteArray(), &out);
	out << tr("Clear chat");
	return out;
}

/* A GROUP'S MEMBERS FROM ITS ROW'S MENU, sec 1246, fuzzypickles' 1900Z item
 * 3: each act its own entry, "WHAT: WHO", which the menu shows as a
 * submenu of WHAT -- a contact added, a member made an admin or stopped
 * being one, a member removed -- and this device's copy deleted. Offered to
 * an admin; to anybody else offered disabled, saying why. */
void fzn_conversations_view::members_menu(const QString &group, QStringList *out)
{
	fzn_rpc_group_show_resp_t show;
	fzn_rpc_peer_list_resp_t peers;
	QByteArray name = group.toUtf8();
	QSet<QString> in;

	m_members.clear();
	memset(&show, 0, sizeof show);
	memset(&peers, 0, sizeof peers);
	if (fzn_rpc_group_show(&m_rpc->c, name.constData(), (size_t)name.size(), &show) != FZN_RPC_OK) {
		free(show.members);
		*out << tr("Leave the group");
		return;
	}
	if (!show.is_admin) {
		const QString why = tr("only the group's admins change who is in it");
		*out << tr("Add a member") << tr("Remove a member");
		m_refused.insert(tr("Add a member"), why);
		m_refused.insert(tr("Remove a member"), why);
	} else {
		for (size_t i = 0; i < show.member_count; i++) {
			const fzn_rpc_group_member_entry_t *m = &show.members[i];
			const QString who = QString::fromUtf8(m->name, (int)m->name_len);
			/* A NAMELESS MEMBER is this user or no contact: nothing to
			 * name it by in a menu. */
			if (who.isEmpty() || !memcmp(m->root_pubkey, show.self_root, 32))
				continue;
			in.insert(who);
			m_members.insert(who, m_members.contains(who) ? QByteArray() : QByteArray((const char *)m->root_pubkey, 32));
			*out << (m->admin ? tr("Stop being an admin: %1").arg(who) : tr("Make an admin: %1").arg(who))
			     << tr("Remove: %1").arg(who);
		}
		/* ONLY A CONTACT WHO STANDS JOINS, as group_view offers (sec 1118). */
		if (fzn_rpc_peer_list(&m_rpc->c, &peers) == FZN_RPC_OK)
			for (size_t i = 0; i < peers.count; i++) {
				const QString who = QString::fromUtf8(peers.entries[i].name, (int)peers.entries[i].name_len);
				static const uint8_t no_root[32] = { 0 };
				if (peers.entries[i].state != FZN_RPC_CONTACT_ACTIVE || in.contains(who))
					continue;
				*out << tr("Add a member: %1").arg(who);
				m_members.insert(who, m_members.contains(who) ? QByteArray()
				                                              : QByteArray((const char *)peers.entries[i].root_pubkey, 32));
				/* ADDED FROM A PREKEY, sec 1502: no root key yet, and a group
				 * names its members by root key -- offered disabled saying
				 * so, as fuzzypickles' list does. */
				if (!memcmp(peers.entries[i].root_pubkey, no_root, 32))
					m_refused.insert(tr("Add a member: %1").arg(who),
					                 tr("added from a prekey; no verified identity"));
			}
	}
	*out << tr("Leave the group");
	free(show.members);
	free(peers.entries);
}

/* THE KEY OF THE ONE GOING BY `who` NOW: a contact where they are to join, else a member
 * of the group. Empty where none does, or two: the node then says so of the name. */
QByteArray fzn_conversations_view::member_key(const QString &by, const QString &who, bool joins)
{
	const QByteArray name = who.toUtf8(), group = by.toUtf8();
	fzn_rpc_group_show_resp_t show;
	fzn_rpc_peer_list_resp_t peers;
	QByteArray key;
	int found = 0;

	memset(&show, 0, sizeof show);
	memset(&peers, 0, sizeof peers);
	if (joins && fzn_rpc_peer_list(&m_rpc->c, &peers) == FZN_RPC_OK)
		for (size_t i = 0; i < peers.count; i++)
			if (peers.entries[i].name_len == (size_t)name.size() && !memcmp(peers.entries[i].name, name.constData(), (size_t)name.size())
			    && found++ == 0)
				key = QByteArray((const char *)peers.entries[i].root_pubkey, 32);
	if (!joins && fzn_rpc_group_show(&m_rpc->c, group.constData(), (size_t)group.size(), &show) == FZN_RPC_OK)
		for (size_t i = 0; i < show.member_count; i++)
			if (show.members[i].name_len == (size_t)name.size() && !memcmp(show.members[i].name, name.constData(), (size_t)name.size())
			    && found++ == 0)
				key = QByteArray((const char *)show.members[i].root_pubkey, 32);
	free(show.members);
	free(peers.entries);
	return found == 1 && fzn_gui_is_key(key) ? key : QByteArray();
}

/* ONE MEMBER ACT from the menu, sec 1246, said as done -- or, for an admin's
 * change other admins must agree to, how many more must ask. `by` is the group as the
 * node takes it, by its id, and `group` its name, to say. BY THEIR KEYS both, where a name
 * chosen twice could have changed hands between. */
bool fzn_conversations_view::member_act(const QString &by, const QString &group, const QString &action)
{
	const QByteArray name = by.toUtf8();
	const int colon = action.indexOf(QStringLiteral(": "));
	const QString what = colon > 0 ? action.left(colon) : action, who = colon > 0 ? action.mid(colon + 2) : QString();
	const QByteArray key = who.isEmpty() ? QByteArray() : member_key(by, who, what == tr("Add a member"));
	const QByteArray peer = key.isEmpty() ? who.toUtf8() : key.toHex();
	size_t approvals = 0, needed = 0;
	int rc;

	if (what == tr("Leave the group")) {
		/* CONFIRMED BY CHOOSING IT AGAIN, not by a dialog over the list:
		 * the first choice says what it does, the second within
		 * FZN_CONVERSATIONS_CONFIRM_S does it. */
		const qint64 now = QDateTime::currentSecsSinceEpoch();
		if (m_armed != by || now > m_armed_at + FZN_CONVERSATIONS_CONFIRM_S) {
			m_armed = by;
			m_armed_at = now;
			/* WHAT IT IS, fuzzypickles' of 2026-12-17: this user out of the group on
			 * every device of theirs, where it said a copy here was deleted. */
			say(tr("Choose \"Leave the group\" again to leave %1 on all your devices; only an admin can let you in "
			       "again.")
			            .arg(fzn_own_way(group)));
			return true;
		}
		m_armed.clear();
		if (fzn_rpc_group_delete(&m_rpc->c, name.constData(), (size_t)name.size()) != FZN_RPC_OK) {
			say(failed_words(m_rpc));
			return false;
		}
		/* THE LIST WITHOUT IT, and then said: a refresh says its own. */
		refresh();
		say(tr("You have left %1.").arg(fzn_own_way(group)));
		return true;
	}
	if (who.isEmpty())
		return false;
	if (m_members_drawn.contains(who) && fzn_gui_is_key(m_members_drawn.value(who)) && m_members_drawn.value(who) != key) {
		say(tr("%1 is somebody else now. Nothing was changed.").arg(fzn_own_way(who)));
		return false;
	}
	/* TAKING SOMEBODY OUT, OR CHANGING WHO RUNS IT, CONFIRMED by choosing it
	 * again within FZN_CONVERSATIONS_CONFIRM_S (sec 1501), as deleting is:
	 * the first choice says what it will do. */
	if (what == tr("Remove") || what == tr("Make an admin") || what == tr("Stop being an admin")) {
		const qint64 now = QDateTime::currentSecsSinceEpoch();
		const QString again = what + QStringLiteral(": ") + fzn_own_way(who);
		const QString chosen = by + QLatin1Char('\x1f') + action + QLatin1Char('\x1f') + QString::fromUtf8(peer);
		if (m_armed != chosen || now > m_armed_at + FZN_CONVERSATIONS_CONFIRM_S) {
			m_armed = chosen;
			m_armed_at = now;
			say(what == tr("Remove")
			                          ? tr("Choose \"%1\" again to take %2 out of %3.").arg(again, fzn_own_way(who), fzn_own_way(group))
			                  : what == tr("Make an admin")
			                          ? tr("Choose \"%1\" again to make %2 an admin of %3.").arg(again, fzn_own_way(who), fzn_own_way(group))
			                          : tr("Choose \"%1\" again to stop %2 being an admin of %3.")
			                                    .arg(again, fzn_own_way(who), fzn_own_way(group)));
			return true;
		}
		m_armed.clear();
	}
	if (what == tr("Add a member"))
		rc = fzn_rpc_group_add_member(&m_rpc->c, name.constData(), (size_t)name.size(), peer.constData(),
		                              (size_t)peer.size());
	else if (what == tr("Remove"))
		rc = fzn_rpc_group_remove_member(&m_rpc->c, name.constData(), (size_t)name.size(), peer.constData(),
		                                 (size_t)peer.size());
	else if (what == tr("Make an admin") || what == tr("Stop being an admin"))
		rc = fzn_rpc_group_admin(&m_rpc->c, name.constData(), (size_t)name.size(), peer.constData(),
		                         (size_t)peer.size(), what == tr("Make an admin") ? 1 : 0, &approvals, &needed);
	else
		return false;
	if (rc != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	/* THE HOST TOLD, so a roster it shows follows at once (sec 1508). */
	if (m_members_told)
		m_members_told(group);
	/* THE K OF N SAID, sec 1012: a change waiting on other admins is not done. */
	if (needed > approvals)
		say((needed - approvals == 1 ? tr("Asked. It takes effect when 1 more admin asks.")
		                              : tr("Asked. It takes effect when %1 more admins ask.").arg(needed - approvals)));
	else if (what == tr("Add a member"))
		say(tr("%1 is in %2 now.").arg(fzn_own_way(who), fzn_own_way(group)));
	else if (what == tr("Remove"))
		say(tr("%1 is no longer in %2.").arg(fzn_own_way(who), fzn_own_way(group)));
	else
		say(what == tr("Make an admin") ? tr("%1 is an admin of %2 now.").arg(fzn_own_way(who), fzn_own_way(group))
		                                              : tr("%1 is no longer an admin of %2.").arg(fzn_own_way(who), fzn_own_way(group)));
	return true;
}

/* A CHOICE FOR ONE CONVERSATION, sec 1269: `message.read.HEX` or (sec
 * 1813) `message.typing.HEX`, HEX its key's first 24 bytes, as the client
 * names the node's `message/read/HEX`; the choice for every conversation
 * beside it. THREE WAYS, as working-practice's settings rule asks: follow
 * the choice for every conversation -- saying what that is now -- or tell,
 * or not. */
struct conversation_choice {
	const char *every;  /* the setting for every conversation */
	const char *one;    /* its prefix for one */
	const char *what;   /* the submenu */
	const char *tell;   /* on */
	const char *dont;   /* off */
	const char *told;   /* said after on, %1 the conversation */
	const char *untold; /* said after off */
};

static const conversation_choice READ_MARKS = { "message.read-marks", "message.read.", "Read marks",
	                                        "Tell them when I read", "Don't tell them",
	                                        "%1 is told when you read.", "%1 is not told when you read." };
/* WHETHER THEY SEE THIS USER TYPING, sec 1813: `message/typing` had no
 * control but the settings list's, though it is a conversation's. */
static const conversation_choice TYPING = { "message.typing", "message.typing.", "Typing",
	                                    "Show them when I type", "Don't show them",
	                                    "%1 sees when you type.", "%1 does not see when you type." };

/* WHETHER THIS USER IS TOLD where somebody names them in a group they muted,
 * sec 2156. */
static const conversation_choice NAMED = { "message.named", "message.named.", "When named",
	                                   "Tell me even when muted", "Don't tell me when muted",
	                                   "You are told when you are named in %1, muted or not.",
	                                   "You are not told when you are named in %1 while it is muted." };

static QStringList choices_begin()
{
	QStringList out;

	for (const conversation_choice *c : { &READ_MARKS, &TYPING, &NAMED })
		out << QObject::tr(c->what) + QStringLiteral(": ");
	return out;
}

static QByteArray choice_key(const conversation_choice &c, const QByteArray &key)
{
	return QByteArray(c.one) + key.left(24).toHex();
}

static void choice_menu(fzn_gui_rpc *rpc, const conversation_choice &c, const QByteArray &key, QStringList *out)
{
	fzn_rpc_config_get_resp_t own, all;
	const QByteArray k = choice_key(c, key);
	const QString what = QObject::tr(c.what) + QStringLiteral(": ");
	const QString mark = QStringLiteral(" *");
	bool everywhere = false, everywhere_read = false;
	int chosen = -1; /* -1 follows, -2 not read */

	memset(&own, 0, sizeof own);
	memset(&all, 0, sizeof all);
	/* A READ THAT FAILED IS SAID UNREAD, sec 2029: it read as "off", and as
	 * this conversation following that, which nobody had chosen. */
	if (fzn_rpc_config_get(&rpc->c, c.every, strlen(c.every), &all) == FZN_RPC_OK) {
		everywhere_read = true;
		everywhere = all.value_len == 2 && !memcmp(all.value, "on", 2);
	}
	if (fzn_rpc_config_get(&rpc->c, k.constData(), (size_t)k.size(), &own) != FZN_RPC_OK)
		chosen = -2;
	else if (own.set_at)
		chosen = own.value_len == 2 && !memcmp(own.value, "on", 2) ? 1 : 0;
	*out << what
	                        + (everywhere_read ? QObject::tr("As everywhere (%1)")
	                                                     .arg(everywhere ? QObject::tr("on") : QObject::tr("off"))
	                                           : QObject::tr("As everywhere (not read)"))
	                        + (chosen == -1 ? mark : QString())
	     << what + QObject::tr(c.tell) + (chosen == 1 ? mark : QString())
	     << what + QObject::tr(c.dont) + (chosen == 0 ? mark : QString());
}

static bool told_when_named(fzn_gui_rpc *rpc, const QByteArray &key)
{
	const QByteArray k = choice_key(NAMED, key);
	fzn_rpc_config_get_resp_t own, all;

	memset(&own, 0, sizeof own);
	memset(&all, 0, sizeof all);
	/* THE GROUP'S OWN WORD where it has one; on where nothing is chosen, or none can
	 * be read. */
	if (fzn_rpc_config_get(&rpc->c, k.constData(), (size_t)k.size(), &own) == FZN_RPC_OK && own.set_at)
		return own.value_len == 2 && !memcmp(own.value, "on", 2);
	return fzn_rpc_config_get(&rpc->c, NAMED.every, strlen(NAMED.every), &all) != FZN_RPC_OK
	       || (all.value_len == 2 && !memcmp(all.value, "on", 2));
}

/* WHAT A CONVERSATION'S CHOICE STANDS AT, read again before it is written
 * (sec 2029): 1 read, 0 not -- `*why` then the words. */
static int choice_read(fzn_gui_rpc *rpc, const conversation_choice &c, const QByteArray &key, QString *why)
{
	fzn_rpc_config_get_resp_t own, all;
	const QByteArray k = choice_key(c, key);

	memset(&own, 0, sizeof own);
	memset(&all, 0, sizeof all);
	if (fzn_rpc_config_get(&rpc->c, c.every, strlen(c.every), &all) == FZN_RPC_OK
	    && fzn_rpc_config_get(&rpc->c, k.constData(), (size_t)k.size(), &own) == FZN_RPC_OK)
		return 1;
	*why = failed_words(rpc);
	if (why->endsWith(QLatin1Char('.')))
		why->chop(1);
	return 0;
}

/* 1 done, 0 failed, -1 not this choice's. */
static int choice_act(fzn_gui_rpc *rpc, const conversation_choice &c, const QByteArray &key, const QString &name,
                      const QString &action, QString *said)
{
	const QByteArray k = choice_key(c, key);
	const QString what = QObject::tr(c.what) + QStringLiteral(": ");
	QString a = action;
	int rc;

	if (!a.startsWith(what))
		return -1;
	if (key.size() != 32)
		return 0;
	if (a.endsWith(QStringLiteral(" *")))
		a.chop(2);
	a = a.mid(what.size());
	const bool follow = a.startsWith(QObject::tr("As everywhere")), on = a == QObject::tr(c.tell);
	/* NOT WRITTEN OVER A VALUE UNREAD, sec 2029: a menu offered over a
	 * read that failed, chosen, wrote a choice whose standing nobody saw.
	 * Read again first; still unread, nothing is written, said. */
	if (follow || on || a == QObject::tr(c.dont)) {
		QString why;

		if (!choice_read(rpc, c, key, &why)) {
			*said = QObject::tr("%1 for %2 was not changed: it could not be read (%3).")
			                .arg(QObject::tr(c.what), fzn_own_way(name), why);
			return 0;
		}
	}
	if (follow)
		rc = fzn_rpc_config_clear(&rpc->c, k.constData(), (size_t)k.size());
	else if (on || a == QObject::tr(c.dont))
		rc = fzn_rpc_config_set(&rpc->c, k.constData(), (size_t)k.size(), on ? "on" : "off", on ? 2u : 3u,
		                        nullptr, 0, nullptr);
	else
		return 0;
	if (rc != FZN_RPC_OK) {
		*said = failed_words(rpc);
		return 0;
	}
	*said = follow ? QObject::tr("%1 follows your choice for every conversation.").arg(fzn_own_way(name))
	               : QObject::tr(on ? c.told : c.untold).arg(fzn_own_way(name));
	return 1;
}

void fzn_conversations_view::read_marks_menu(const QByteArray &key, QStringList *out)
{
	for (const row &r : m_rows)
		if (r.key == key && key.size() == 32) {
			if (r.muted)
				*out << tr("Unmute");
			/* HEARD ON THIS DEVICE while the others stay quiet, sec 2180. */
			if (r.muted && !r.muted_here)
				*out << tr("Unmute on this device only");
			else
				for (const char *how : MUTE_FOR)
					*out << QObject::tr(how);
			if (!r.muted)
				for (const char *how : MUTE_HERE_FOR)
					*out << QObject::tr(how);
			/* ITS OWN HOURS, and whether it is heard while everybody is quiet, sec 2288. */
			if (m_quiet->known())
				*out << tr("When it is quiet...");
			*out << (r.pinned ? tr("Unpin from the top") : tr("Pin to the top"));
			/* OUT OF THE LIST with its lines kept, sec 2168. */
			if (r.away)
				*out << tr("Bring back");
			else if (m_can_put_away)
				*out << tr("Put away");
			/* NOTHING TO MARK where it is unread already. */
			if (r.marked)
				*out << tr("Remove the unread mark");
			else if (!r.unread)
				*out << tr("Mark unread");
		}
	if (key.size() != 32)
		return;
	choice_menu(m_rpc, READ_MARKS, key, out);
	choice_menu(m_rpc, TYPING, key, out);
	for (const row &r : m_rows)
		if (r.key == key && r.kind == ROW_GROUP)
			choice_menu(m_rpc, NAMED, key, out);
	fade_menu(key, out);
}

/* HOW LONG THE LINES OF ONE CONVERSATION STAY, sec 2160: the submenu's four times and
 * for good, the one that stands marked, and what the other side says of theirs. */
void fzn_conversations_view::fade_menu(const QByteArray &key, QStringList *out)
{
	const QByteArray who = key.toHex();
	const QString what = tr("Lines go") + QStringLiteral(": "), mark = QStringLiteral(" *");
	uint32_t mine = 0, theirs = 0;
	uint64_t theirs_at = 0;
	bool listed = false;

	if (fzn_rpc_fade_get(&m_rpc->c, who.constData(), (size_t)who.size(), &mine, &theirs, &theirs_at) != FZN_RPC_OK)
		return;
	*out << what + tr("Never") + (mine ? QString() : mark);
	for (uint32_t s : FZN_FADE_OFFERED) {
		listed = listed || s == mine;
		*out << what + tr("After %1").arg(fzn_span_words(s)) + (s == mine ? mark : QString());
	}
	if (mine && !listed)
		*out << what + tr("After %1").arg(fzn_span_words(mine)) + mark;
}

bool fzn_conversations_view::fade_act(const QByteArray &key, const QString &conversation, const QString &action)
{
	const QByteArray who = key.toHex();
	const QString what = tr("Lines go") + QStringLiteral(": "), name = fzn_conversation_name(conversation);
	uint32_t seconds = 0;

	if (action.endsWith(QStringLiteral(" *"))) {
		say(action.contains(tr("Never")) ? tr("Lines with %1 stay on your devices.").arg(fzn_own_way(name))
		                                 : tr("That is how it is with %1 already.").arg(fzn_own_way(name)));
		return true;
	}
	if (action != what + tr("Never")) {
		for (uint32_t s : FZN_FADE_OFFERED)
			if (action == what + tr("After %1").arg(fzn_span_words(s)))
				seconds = s;
		if (!seconds)
			return false;
		/* CONFIRMED BY CHOOSING IT AGAIN, saying what is promised and what is not. */
		if (!m_clear_again.confirmed(QString::fromLatin1(who) + QLatin1Char('\n') + action)) {
			say(tr("Choose \"After %1\" again: lines with %2 written from now on go from your devices then, and %2 is "
			       "told. Theirs go only if they choose the same, and nothing can hold them to it.")
			            .arg(fzn_span_words(seconds), fzn_own_way(name)));
			return true;
		}
	}
	if (fzn_rpc_fade_set(&m_rpc->c, who.constData(), (size_t)who.size(), seconds) != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	refresh();
	say(seconds ? tr("Lines with %1 written from now on go from your devices after %2.").arg(fzn_own_way(name), fzn_span_words(seconds))
	            : tr("Lines with %1 written from now on stay on your devices.").arg(fzn_own_way(name)));
	return true;
}

bool fzn_conversations_view::read_marks_act(const QByteArray &key, const QString &name, const QString &action)
{
	QString said;
	int r = choice_act(m_rpc, READ_MARKS, key, name, action, &said);

	if (r < 0)
		r = choice_act(m_rpc, TYPING, key, name, action, &said);
	if (r < 0)
		r = choice_act(m_rpc, NAMED, key, name, action, &said);
	if (r < 0)
		return false;
	say(said);
	return r == 1;
}

/* BY ITS KEY, `by` as the node takes it: asked about bob and chosen again once somebody
 * else had the name, it was their chat that went, on every device, for good. */
bool fzn_conversations_view::clear_chat(const QByteArray &key, const QString &by, const QString &conversation)
{
	const QByteArray who = by.toUtf8();
	const QString name = fzn_conversation_name(conversation);

	/* CONFIRMED BY CHOOSING IT AGAIN, as leaving a group is: the first choice says what
	 * goes, whose copies stay, and that nothing brings it back. */
	if (!m_clear_again.confirmed(by)) {
		fzn_rpc_kept_id_t *kept = nullptr;
		size_t n = 0;
		QString words = tr("Choose \"Clear chat\" again to delete everything with %1 up to now, on all your devices. It cannot be "
		                   "undone. Other people keep their copies.")
		                        .arg(fzn_own_way(name));

		/* AND WHAT STAYS, sec 2185: the lines of it this user keeps. */
		if (key.size() == 32 && fzn_rpc_kept_in(&m_rpc->c, (const uint8_t *)key.constData(), &kept, &n) == FZN_RPC_OK && n)
			words += QLatin1Char(' ') + tr("%n line(s) you keep stay.", nullptr, (int)n);
		free(kept);
		say(words);
		return true;
	}
	if (fzn_rpc_conversation_clear(&m_rpc->c, who.constData(), (size_t)who.size()) != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	/* MARKED UNREAD BY HAND, sec 2145, to come back to what was in it: that is
	 * gone. What is typed there and not sent is this user's still, and stays. */
	unmark(conversation, key);
	refresh();
	say(tr("The chat with %1 is cleared. Your other devices follow as they are heard from.").arg(fzn_own_way(name)));
	return true;
}

bool fzn_conversations_view::act(int group, int row, const QString &action)
{
	QTreeWidgetItem *item = row_item(group, row);
	const int kind = item ? item->data(0, ROLE_KIND).toInt() : 0;
	const QString to = item ? item->data(0, ROLE_OPEN).toString() : QString();
	if (kind != ROW_CONTACT && kind != ROW_GROUP)
		return false;
	/* A CONTACT NO LONGER ACTIVE IS SENT NOTHING, saying why (sec 1499). */
	if (kind == ROW_CONTACT && !item->data(0, ROLE_STANDING).toString().isEmpty()
	    && (action == tr("Send a file...") || action == tr("Call") || action == tr("Video call")
	        || action == tr("Share my location"))) {
		say(tr("%1 is %2.").arg(fzn_own_way(to), item->data(0, ROLE_STANDING).toString()));
		return false;
	}
	/* REFUSED TO ONE WHO IS NOT AN ADMIN, saying why, as offered. */
	if (kind == ROW_GROUP && (action == tr("Add a member") || action == tr("Remove a member"))) {
		if (!m_refused.value(action).isEmpty())
			say(m_refused.value(action));
		return false;
	}
	/* A MEMBER OFFERED DISABLED, REFUSED SAYING WHY if chosen anyway (sec
	 * 1502). */
	if (kind == ROW_GROUP && action.startsWith(tr("Add a member: ")) && !m_refused.value(action).isEmpty()) {
		say(tr("%1: %2.").arg(action, m_refused.value(action)));
		return false;
	}
	if (kind == ROW_GROUP
	    && (action.startsWith(tr("Add a member: ")) || action.startsWith(tr("Remove: "))
	        || action.startsWith(tr("Make an admin: ")) || action.startsWith(tr("Stop being an admin: "))
	        || action == tr("Leave the group")))
		return member_act(who_of(item).mid(1), to.mid(1), action);
	if (kind == ROW_CONTACT && action == tr("Is it really them?")) {
		const QByteArray key = item->data(0, ROLE_KEY).toByteArray();

		if (!m_check_told || key.size() != 32)
			return false;
		m_check_told(QString::fromLatin1(key.toHex()), to);
		return true;
	}
	/* MUTED, for a time or for good, sec 2153; "Mute" alone, which is not
	 * offered, is for good to a host that says it. */
	int how = action == tr("Mute") ? 4 : -1, here = 0;
	for (int k = 0; k < (int)(sizeof(MUTE_FOR) / sizeof(MUTE_FOR[0])); k++)
		if (action == QObject::tr(MUTE_FOR[k]) || action == QObject::tr(MUTE_HERE_FOR[k])) {
			how = k;
			here = action == QObject::tr(MUTE_HERE_FOR[k]);
		}
	const bool heard = action == tr("Unmute on this device only");
	if (how >= 0 || heard || action == tr("Unmute")) {
		const QByteArray key = item->data(0, ROLE_KEY).toByteArray();
		const uint32_t now = m_now ? m_now : (uint32_t)time(NULL);
		const uint32_t for_s = how >= 0 ? mute_seconds(how, now) : 0u;
		if (key.size() != 32
		    || (heard  ? fzn_rpc_mute(&m_rpc->c, (const uint8_t *)key.constData(), 0)
		        : here ? fzn_rpc_mute_for(&m_rpc->c, (const uint8_t *)key.constData(), for_s)
		               : fzn_rpc_mute_all(&m_rpc->c, (const uint8_t *)key.constData(), how >= 0, for_s, &here)) != FZN_RPC_OK) {
			say(failed_words(m_rpc));
			return false;
		}
		(void)refresh();
		say(heard    ? tr("%1 is not muted on this device.").arg(fzn_own_way(to))
		    : how < 0 ? tr("%1 is not muted any more.").arg(fzn_own_way(to))
		    : !for_s ? (here ? tr("%1 is muted on this device only.") : tr("%1 is muted on all your devices.")).arg(fzn_own_way(to))
		             : (here ? tr("%1 is %2.") : tr("%1 is %2 on all your devices.")).arg(fzn_own_way(to), mute_words(now, for_s, here)));
		return true;
	}
	if (action == tr("When it is quiet...")) {
		if (m_quiet->open(item->data(0, ROLE_KEY).toByteArray(), to))
			return true;
		say(failed_words(m_rpc));
		return false;
	}
	if (action == tr("Clear chat"))
		return clear_chat(item->data(0, ROLE_KEY).toByteArray(), who_of(item), to);
	if (action == tr("Pin to the top") || action == tr("Unpin from the top"))
		return mark(item->data(0, ROLE_KEY).toByteArray(), to, FZN_RPC_MARK_PINNED, action == tr("Pin to the top"));
	if (action == tr("Put away") || action == tr("Bring back"))
		return put_away(item->data(0, ROLE_KEY).toByteArray(), to, action == tr("Put away"));
	if (action == tr("Mark unread") || action == tr("Remove the unread mark"))
		return mark(item->data(0, ROLE_KEY).toByteArray(), to, FZN_RPC_MARK_UNREAD, action == tr("Mark unread"));
	if (action.startsWith(tr("Lines go") + QStringLiteral(": ")))
		return fade_act(item->data(0, ROLE_KEY).toByteArray(), to, action);
	if (action.startsWith(tr("Read marks: ")) || action.startsWith(tr("Typing: "))
	    || action.startsWith(tr("When named: ")))
		return read_marks_act(item->data(0, ROLE_KEY).toByteArray(), to, action);
	if (kind == ROW_CONTACT
	    && (action == tr("Share my location") || action.startsWith(tr("Share my location: "))
	        || action == tr("Stop sharing my location"))) {
		/* AT THE PRECISION CHOSEN (sec 1501): exactly, within a kilometre or
		 * within ten -- the plain action exactly, as the location view's
		 * default has it (sec 1119). */
		const bool on = action != tr("Stop sharing my location");
		const int precision = action == tr("Share my location: within a kilometre") ? FZN_RPC_LOCATION_PRECISION_COARSE
		                      : action == tr("Share my location: within ten kilometres")
		                              ? FZN_RPC_LOCATION_PRECISION_REGION
		                              : FZN_RPC_LOCATION_PRECISION_EXACT;
		const QByteArray who = who_of(item).toUtf8();
		int siblings = 0;
		if (fzn_rpc_location_share(&m_rpc->c, who.constData(), (size_t)who.size(), on ? 1 : 0, precision, &siblings)
		    != FZN_RPC_OK) {
			say(failed_words(m_rpc));
			return false;
		}
		/* HELD HERE ALONE, sec 2028: a device that may not write the estate's
		 * settings changes only its own share, and the others go on serving it. */
		if (!siblings)
			say(fzn_share_here_only_words(to, on));
		else
			say(on ? tr("%1 can see your position now.").arg(fzn_own_way(to)) : tr("%1 no longer sees your position.").arg(fzn_own_way(to)));
		/* THE HOST TOLD (sec 1513), so it can say what is true of this
		 * device -- location switched off here, a permission not yet
		 * given -- which a grant alone does not; and how far it reached. */
		if (m_location_told)
			m_location_told(to, on, siblings != 0);
		return true;
	}
	if (action == fzn_export_words())
		return export_by(to, who_of(item).toUtf8(), QString());
	if (!m_act)
		return false;
	if (action == tr("Send a file...")) {
		m_act(QStringLiteral("file"), to);
		return true;
	}
	if (kind == ROW_CONTACT && (action == tr("Call") || action == tr("Video call"))) {
		m_act(action == tr("Call") ? QStringLiteral("call") : QStringLiteral("video"), to);
		return true;
	}
	if (kind == ROW_GROUP && action == tr("Members and admins...")) {
		m_act(QStringLiteral("members"), to.mid(1));
		return true;
	}
	if (kind == ROW_GROUP && action == tr("Call everyone")) {
		/* THE GROUP'S CALL, handed over as @NAME, sec 1984: the node rings
		 * every member who is this user's contact and names the group in each
		 * ring, so those rung are told it is the group's call, and every end
		 * keeps it in the group's history. Handed over as the members' names,
		 * each rung read "bob is calling you" and kept it as bob's. */
		QStringList who;
		if (!callable(who_of(item).mid(1), &who))
			return false;
		if (who.isEmpty()) {
			say(tr("Nobody else in %1 to call.").arg(to.mid(1)));
			return false;
		}
		m_act(QStringLiteral("call"), to);
		return true;
	}
	return false;
}
