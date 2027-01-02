/* The agenda as a widget: gui/agenda_view.h, sec 1639. */
#include "agenda_view.h"
#include "own_way.h"
#include "keep_place.h"
#include "answer_near.h"
#include "open_on_tap.h"
#include "plain_label.h"
#include "rpc_ask.h"
#include "tab_as_read.h"
#include <qtkit/qtkit_flow_layout.h>
#include <qtkit/qtkit_list.h>

#include <algorithm>

#include <QDateTime>
#include <QFont>
#include <QHBoxLayout>
#include <QLabel>
#include <QListWidget>
#include <QLocale>
#include <QPushButton>
#include <QVBoxLayout>

#include <stdlib.h>

/* A WEEK's OCCURRENCES at most: past it the rest are counted, not shown. */
#define ROWS_MAX 2000u

/* WHAT A ROW HOLDS beside its note's id (Qt::UserRole): its start, as the
 * node gave it, and its type -- 6 an event, 7 a task, 5 a birthday. */
#define ROLE_START (Qt::UserRole + 1)
#define ROLE_TYPE (Qt::UserRole + 2)
/* WHICH ROW IT IS, for keeping the place (sec 2024): the note's id alone is
 * every day of a repeating event's, so its start beside it -- and for a
 * phone's own event, which has no id, its calendar and title. */
#define ROLE_PLACE (Qt::UserRole + 3)
#define TYPE_EVENT 6

/* A CANCELLED ROW, sec 1661: struck through, and said in its text, since
 * a strike is not read aloud. */
static void strike(QListWidgetItem *row)
{
	QFont struck = row->font();

	struck.setStrikeOut(true);
	row->setFont(struck);
	row->setText(row->text() + QStringLiteral(" (cancelled)"));
}

fzn_agenda_view::fzn_agenda_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
        : QWidget(parent), m_rpc(new fzn_gui_rpc)
{
	auto *outer = new QVBoxLayout(this);
	auto *bar = new qtkit_flow_layout(nullptr, 0, -1, -1);

	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	m_week = fzn_plain_sentence(QString(), this);
	m_previous = new QPushButton(QStringLiteral("Previous week"), this);
	m_today = new QPushButton(QStringLiteral("This week"), this);
	m_next = new QPushButton(QStringLiteral("Next week"), this);
	m_skip = new QPushButton(QStringLiteral("Skip this one"), this);
	m_skip->setObjectName(QStringLiteral("skip_occurrence"));
	m_skip->hide();
	m_change = new QPushButton(QStringLiteral("Change this one"), this);
	m_change->setObjectName(QStringLiteral("change_occurrence"));
	m_change->hide();
	m_change_later = new QPushButton(QStringLiteral("Change this and later"), this);
	m_change_later->setObjectName(QStringLiteral("change_later"));
	m_change_later->hide();
	m_list = new QListWidget(this);
	/* A LONG TITLE WRAPS, sec 1650: at a phone's width it ran past the
	 * edge and the list scrolled sideways (fuzzypickles, 2026-12-03). */
	m_list->setWordWrap(true);
	m_list->setAccessibleName(QStringLiteral("Agenda"));
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);
	bar->addWidget(m_previous);
	bar->addWidget(m_today);
	bar->addWidget(m_next);
	outer->addWidget(m_week);
	outer->addLayout(bar);
	outer->addWidget(m_list, 1);
	/* UNDER THE LIST, on its own line: beside the week's three buttons it
	 * made the view wider than a 320 px cover screen (qtty_render_test). */
	outer->addWidget(m_skip);
	outer->addWidget(m_change);
	outer->addWidget(m_change_later);
	outer->addWidget(m_status);
	connect(m_previous, &QPushButton::clicked, this, [this]() { previous_week(); });
	connect(m_today, &QPushButton::clicked, this, [this]() { this_week(); });
	connect(m_next, &QPushButton::clicked, this, [this]() { next_week(); });
	connect(m_skip, &QPushButton::clicked, this, [this]() { skip_row(m_list->currentRow()); });
	connect(m_change, &QPushButton::clicked, this, [this]() { change_row(m_list->currentRow()); });
	connect(m_change_later, &QPushButton::clicked, this, [this]() { change_later_row(m_list->currentRow()); });
	/* OFFERED FOR AN EVENT's ROW only: a task moves on when done (sec
	 * 1647), and a birthday is the address book's. SHOWN, NOT GREYED, sec
	 * 1811: three greyed buttons under the list with nothing chosen were
	 * a third of a phone's height for acts on a row not yet there. */
	connect(m_list, &QListWidget::currentRowChanged, this, [this](int row) {
		const QListWidgetItem *item = m_list->item(row);
		const bool event = item && item->data(ROLE_TYPE).toInt() == TYPE_EVENT;

		m_skip->setVisible(event);
		m_change->setVisible(event);
		m_change_later->setVisible(event);
	});
	/* ONE TAP OPENS A ROW, and a screen reader's choice, sec 1651. */
	fzn_open_on_tap(m_list, [this](int row) { open_row(row); });
	m_monday = QDate::currentDate().addDays(1 - QDate::currentDate().dayOfWeek());
	/* AN ACT's ANSWER UNDER THE ACT, sec 1731. */
	fzn_answer_near(this, m_status);
	fzn_tab_as_read(this);
}

fzn_agenda_view::~fzn_agenda_view()
{
	delete m_rpc;
}

bool fzn_agenda_view::show_week(const QDate &day)
{
	if (!day.isValid())
		return false;
	m_monday = day.addDays(1 - day.dayOfWeek());
	fzn_keep_answer::drop(m_status);
	return refresh();
}

bool fzn_agenda_view::previous_week()
{
	return show_week(m_monday.addDays(-7));
}

bool fzn_agenda_view::next_week()
{
	return show_week(m_monday.addDays(7));
}

bool fzn_agenda_view::this_week()
{
	return show_week(QDate::currentDate());
}

bool fzn_agenda_view::refresh()
{
	static fzn_rpc_agenda_row_t found[ROWS_MAX];
	/* THE LOCAL WEEK, as UTC seconds: midnight Monday to midnight Monday,
	 * however long summer time makes it. */
	const qint64 from = QDateTime(m_monday, QTime(0, 0)).toSecsSinceEpoch();
	const qint64 to = QDateTime(m_monday.addDays(7), QTime(0, 0)).toSecsSinceEpoch();
	size_t count = 0, total = 0, i;
	QDate shown_day;
	/* THE ANSWER TO THE PERSON's LAST ACT KEPT across a refresh, sec 1733,
	 * as sec 1225 keeps it in the other views. */
	fzn_keep_answer answer(m_status);

	m_week->setText(QStringLiteral("Week of %1").arg(QLocale().toString(m_monday, QLocale::LongFormat)));
	/* THE ROW CHOSEN AND THE SCROLL KEPT across a refresh, sec 1732: a
	 * host refreshes the page shown every poll. By the row's id and start,
	 * not the id alone: Thursday's chosen, a refresh put the person on
	 * Monday's, and Skip this one skipped Monday (sec 2024). */
	qtkit_keep_place kept(m_list, 0, ROLE_PLACE);
	m_list->clear();
	if (fzn_rpc_agenda(&m_rpc->c, from, to, found, ROWS_MAX, &count, &total) != FZN_RPC_OK) {
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		fzn_keep_answer::said(m_status); /* the view's own words, not an answer */
		return false;
	}
	/* FUZZNET'S AND A PHONE'S OWN, sec 1933, in one order by their times: the node's come in
	 * order, and the outside ones are put among them. */
	struct shown {
		qint64 start, end;
		bool all_day, cancelled;
		int type;
		QString title, id, calendar;
	};
	QList<shown> all;
	for (i = 0; i < count; i++) {
		const fzn_rpc_agenda_row_t &r = found[i];
		/* AN ADDRESS-BOOK ENTRY's BIRTHDAY, sec 1648: its name says whose. */
		const QString title = r.title_len ? QString::fromUtf8(r.title, (int)r.title_len) : QStringLiteral("(untitled)");

		all.append({ (qint64)r.start, (qint64)r.end, r.all_day != 0, r.cancelled != 0, (int)r.type,
		             r.type == 5 ? QStringLiteral("%1's birthday").arg(title) : title,
		             QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(r.id), 32).toHex()), QString() });
	}
	if (m_outside)
		for (const fzn_outside_event &o : m_outside(from, to))
			if (o.end >= from && o.start < to)
				all.append({ o.start, o.end < o.start ? o.start : o.end, o.all_day, false, -1,
				             o.title.isEmpty() ? QStringLiteral("(untitled)") : o.title, QString(), o.calendar });
	std::stable_sort(all.begin(), all.end(), [](const shown &a, const shown &b) { return a.start < b.start; });
	for (const shown &r : all) {
		const QDateTime start = QDateTime::fromSecsSinceEpoch(r.start).toLocalTime();
		const QDateTime end = QDateTime::fromSecsSinceEpoch(r.end).toLocalTime();
		/* BEGUN BEFORE THE WEEK, it is shown on its first day here. */
		const QDate day = start.date() < m_monday ? m_monday : start.date();
		QString when;
		QListWidgetItem *row;

		if (day != shown_day) {
			auto *heading = new QListWidgetItem(QLocale().toString(day, QStringLiteral("dddd d MMMM")));
			QFont bold = heading->font();

			bold.setBold(true);
			heading->setFont(bold);
			heading->setFlags(Qt::ItemIsEnabled);
			m_list->addItem(heading);
			shown_day = day;
		}
		if (r.all_day)
			when = QStringLiteral("All day");
		else if (r.end == r.start)
			when = start.toString(QStringLiteral("HH:mm"));
		else
			when = QStringLiteral("%1–%2").arg(start.toString(QStringLiteral("HH:mm")),
			                                        end.toString(QStringLiteral("HH:mm")));
		row = new QListWidgetItem(r.calendar.isEmpty() ? QStringLiteral("%1  %2").arg(when, fzn_own_way(r.title))
		                                               : QStringLiteral("%1  %2  (%3)").arg(when, fzn_own_way(r.title), fzn_own_way(r.calendar)));
		/* CALLED OFF, sec 1661: still shown, struck through and said, so a
		 * screen reader hears it too. */
		if (r.cancelled)
			strike(row);
		/* FROM A CALENDAR OUTSIDE, sec 1933: read here, and kept where it came from. */
		if (r.type < 0)
			row->setToolTip(QStringLiteral("From the phone's calendar %1: change it there.").arg(r.calendar));
		row->setData(Qt::UserRole, r.id);
		row->setData(ROLE_START, r.start);
		row->setData(ROLE_TYPE, r.type);
		row->setData(ROLE_PLACE, r.id.isEmpty() ? QStringLiteral("%1 %2 %3").arg(QString::number(r.start), r.calendar, r.title)
		                                        : QStringLiteral("%1 %2").arg(r.id, QString::number(r.start)));
		m_list->addItem(row);
	}
	m_status->setText(total == 0 && all.isEmpty() ? QStringLiteral("Nothing this week.")
	                  : count < total ? QStringLiteral("%1 of %2 shown.").arg(count).arg(total)
	                                  : QString());
	answer.restore();
	return true;
}

bool fzn_agenda_view::open_row(int row)
{
	const QListWidgetItem *item = m_list->item(row);
	const QString id = item ? item->data(Qt::UserRole).toString() : QString();

	if (id.isEmpty())
		return false;
	if (m_open)
		m_open(id);
	return true;
}

bool fzn_agenda_view::skip_row(int row)
{
	const QListWidgetItem *item = m_list->item(row);
	QByteArray id;
	qint64 start;
	QString what;

	if (!item || item->data(ROLE_TYPE).toInt() != TYPE_EVENT)
		return false;
	id = QByteArray::fromHex(item->data(Qt::UserRole).toString().toLatin1());
	start = item->data(ROLE_START).toLongLong();
	what = item->text();
	if (id.size() != 32)
		return false;
	if (fzn_rpc_occurrence_skip(&m_rpc->c, reinterpret_cast<const uint8_t *>(id.constData()), start)
	    != FZN_RPC_OK) {
		m_status->setText(QStringLiteral("Not skipped: %1").arg(m_rpc->c.error[0] ? QString::fromUtf8(m_rpc->c.error)
		                                                                       : QString::fromUtf8(
		                                                                                 fzn_gui_rpc_silent(m_rpc))));
		return false;
	}
	refresh();
	m_status->setText(QStringLiteral("Skipped %1 on %2.")
	                          .arg(what, QLocale().toString(QDateTime::fromSecsSinceEpoch(start).toLocalTime().date(),
	                                                        QStringLiteral("dddd d MMMM"))));
	return true;
}

bool fzn_agenda_view::change_row(int row)
{
	return make_from_row(row, false);
}

bool fzn_agenda_view::change_later_row(int row)
{
	return make_from_row(row, true);
}

bool fzn_agenda_view::make_from_row(int row, bool later)
{
	const QListWidgetItem *item = m_list->item(row);
	QByteArray id;
	uint8_t made[32];
	int rc;

	if (!item || item->data(ROLE_TYPE).toInt() != TYPE_EVENT)
		return false;
	id = QByteArray::fromHex(item->data(Qt::UserRole).toString().toLatin1());
	if (id.size() != 32)
		return false;
	rc = later ? fzn_rpc_occurrence_split(&m_rpc->c, reinterpret_cast<const uint8_t *>(id.constData()),
	                                      item->data(ROLE_START).toLongLong(), made)
	           : fzn_rpc_occurrence_detach(&m_rpc->c, reinterpret_cast<const uint8_t *>(id.constData()),
	                                       item->data(ROLE_START).toLongLong(), made);
	if (rc != FZN_RPC_OK) {
		m_status->setText(QStringLiteral("Not changed: %1").arg(m_rpc->c.error[0] ? QString::fromUtf8(m_rpc->c.error)
		                                                                       : QString::fromUtf8(
		                                                                                 fzn_gui_rpc_silent(m_rpc))));
		return false;
	}
	/* THE LIST FIRST, so the row it opens from is the new event's. */
	refresh();
	if (m_open)
		m_open(QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(made), 32).toHex()));
	return true;
}

QString fzn_agenda_view::week() const
{
	return m_week->text();
}

QStringList fzn_agenda_view::rows() const
{
	QStringList out;
	int i;

	for (i = 0; i < m_list->count(); i++)
		out << m_list->item(i)->text();
	return out;
}

QString fzn_agenda_view::status() const
{
	return m_status->text();
}
