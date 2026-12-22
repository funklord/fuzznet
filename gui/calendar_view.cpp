/* The calendar as a widget: gui/calendar_view.h, sec 1654. */
#include "calendar_view.h"
#include "compact.h"
#include "answer_near.h"
#include "open_on_tap.h"
#include "notice_line.h"
#include "phone_layout.h"
#include "plain_label.h"
#include "rpc_ask.h"

#include <QCalendarWidget>
#include <QDateTime>
#include <QFont>
#include <QHBoxLayout>
#include <QLabel>
#include <QListWidget>
#include <QLocale>
#include <QPushButton>
#include <QTextCharFormat>
#include <QVBoxLayout>

#include <algorithm>

/* A MONTH's OCCURRENCES at most: past it the rest are counted, not shown. */
#define ROWS_MAX 6000u

/* A CANCELLED ROW, sec 1661: struck through, and said in its text, since
 * a strike is not read aloud. */
static void strike(QListWidgetItem *row)
{
	QFont struck = row->font();

	struck.setStrikeOut(true);
	row->setFont(struck);
	row->setText(row->text() + QStringLiteral(" (cancelled)"));
}

fzn_calendar_view::fzn_calendar_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
        : QWidget(parent), m_rpc(new fzn_gui_rpc)
{
	auto *outer = new QVBoxLayout(this);

	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	m_month = new QCalendarWidget(this);
	m_month->setFirstDayOfWeek(Qt::Monday);
	m_month->setVerticalHeaderFormat(QCalendarWidget::NoVerticalHeader);
	m_month->setAccessibleName(QStringLiteral("Calendar"));
	/* NO NAVIGATION BAR OF QT's, sec 1680: its month's name opens a menu,
	 * a Qt::Popup, which aborts a Widgets app on Android under TalkBack
	 * (sec 1357). The month is turned by this view's own buttons below. */
	m_month->setNavigationBarVisible(false);
	/* ITS PARTS NAMED, as a screen reader says them: Qt leaves the grid and
	 * the year's field unnamed, and its two arrows speak alike as nothing
	 * (qtty_render_test). Found by the names Qt gives them; the hidden
	 * bar's said as not shown, apart from the buttons that are. */
	{
		static const char *const parts[][2] = {
			{ "qt_calendar_calendarview", "Days of the month" },
			{ "qt_calendar_yearedit", "Year, not shown" },
			{ "qt_calendar_prevmonth", "Previous month, not shown" },
			{ "qt_calendar_nextmonth", "Next month, not shown" },
			{ "qt_calendar_monthbutton", "Choose the month, not shown" },
			{ "qt_calendar_yearbutton", "Choose the year, not shown" },
		};

		for (const auto &part : parts)
			if (QWidget *w = m_month->findChild<QWidget *>(QString::fromLatin1(part[0])))
				w->setAccessibleName(QString::fromLatin1(part[1]));
	}
	m_heading = fzn_plain_label(this);
	m_previous = new QPushButton(QStringLiteral("Previous month"), this);
	m_this = new QPushButton(QStringLiteral("This month"), this);
	m_next = new QPushButton(QStringLiteral("Next month"), this);
	m_new = new QPushButton(QStringLiteral("New event on this day"), this);
	m_new->setObjectName(QStringLiteral("new_event_on_day"));
	m_new->hide();
	m_list = new QListWidget(this);
	/* A LONG TITLE WRAPS, sec 1650. */
	m_list->setWordWrap(true);
	m_list->setAccessibleName(QStringLiteral("The day chosen"));
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);
	{
		auto *bar = new QHBoxLayout();

		bar->addWidget(m_previous);
		bar->addWidget(m_this);
		bar->addWidget(m_next);
		bar->addStretch(1);
		outer->addWidget(m_heading);
		outer->addLayout(bar);
	}
	outer->addWidget(m_month);
	connect(m_previous, &QPushButton::clicked, this, [this]() { previous_month(); });
	connect(m_this, &QPushButton::clicked, this, [this]() { this_month(); });
	connect(m_next, &QPushButton::clicked, this, [this]() { next_month(); });
	outer->addWidget(m_new, 0, Qt::AlignLeft);
	outer->addWidget(m_list, 1);
	connect(m_new, &QPushButton::clicked, this, [this]() { new_event(); });
	outer->addWidget(m_status);
	/* TURNING THE MONTH asks for it; choosing a day in it asks nothing. */
	connect(m_month, &QCalendarWidget::currentPageChanged, this, [this](int year, int month) {
		if (!m_filling && QDate(year, month, 1) != m_first)
			show_day(QDate(year, month, 1));
	});
	connect(m_month, &QCalendarWidget::selectionChanged, this, [this]() {
		if (m_filling)
			return;
		if (QDate(m_month->selectedDate().year(), m_month->selectedDate().month(), 1) != m_first)
			show_day(m_month->selectedDate());
		else
			fill_day();
	});
	/* ONE TAP OPENS A ROW, and a screen reader's choice, sec 1651. */
	fzn_open_on_tap(m_list, [this](int row) { open_row(row); });
	m_first = QDate(QDate::currentDate().year(), QDate::currentDate().month(), 1);
	/* AN ACT's ANSWER UNDER THE ACT, sec 1731. */
	fzn_answer_near(this, m_status);
	fzn_phone_layout_watch(this);
}

void fzn_calendar_view::resizeEvent(QResizeEvent *event)
{
	/* SEVEN ROWS, the days' names and six weeks, each a finger's height, as
	 * far as three quarters of what the month and the day's list share: a
	 * share and not a least height, which a phone turned sideways could not
	 * shrink from. Qt's own size, 21 px a day, elsewhere. */
	const bool phone = fzn_phone_layout(width()) && fzn_finger();
	auto *outer = static_cast<QVBoxLayout *>(layout());

	outer->setStretchFactor(m_month, phone ? 3 : 0);
	m_month->setMaximumHeight(phone ? 7 * FZN_NOTICE_LINE_TOUCH_PX : QWIDGETSIZE_MAX);
	QWidget::resizeEvent(event);
}

fzn_calendar_view::~fzn_calendar_view()
{
	delete m_rpc;
}

void fzn_calendar_view::set_new_event(std::function<void(const QDate &)> made)
{
	m_new_event = std::move(made);
	m_new->setVisible(bool(m_new_event));
}

bool fzn_calendar_view::new_event()
{
	if (!m_new_event)
		return false;
	m_new_event(chosen());
	return true;
}

bool fzn_calendar_view::previous_month()
{
	return show_day(m_first.addMonths(-1));
}

bool fzn_calendar_view::next_month()
{
	return show_day(m_first.addMonths(1));
}

bool fzn_calendar_view::this_month()
{
	return show_day(QDate::currentDate());
}

QString fzn_calendar_view::month() const
{
	return m_heading->text();
}

QList<QDate> fzn_calendar_view::days_of(const item &it) const
{
	const QDate first = QDateTime::fromSecsSinceEpoch(it.start).toLocalTime().date();
	QDate last = QDateTime::fromSecsSinceEpoch(it.end).toLocalTime().date();
	const QDate month_end = m_first.addMonths(1).addDays(-1);
	QList<QDate> out;

	/* AN END AT MIDNIGHT is the day before's end: a whole day ends at
	 * the next one's start. */
	if (it.end > it.start && QDateTime::fromSecsSinceEpoch(it.end).toLocalTime().time() == QTime(0, 0))
		last = last.addDays(-1);
	if (last < first)
		last = first;
	for (QDate d = first < m_first ? m_first : first; d <= last && d <= month_end; d = d.addDays(1))
		out << d;
	return out;
}

bool fzn_calendar_view::show_day(const QDate &day)
{
	static fzn_rpc_agenda_row_t found[ROWS_MAX];
	size_t count = 0, total = 0, i;
	QDate chosen = day.isValid() ? day : QDate::currentDate();

	m_first = QDate(chosen.year(), chosen.month(), 1);
	m_heading->setText(QLocale().toString(m_first, QStringLiteral("MMMM yyyy")));
	/* THE LOCAL MONTH, as UTC seconds: midnight on its first to midnight
	 * on the next month's, however summer time moves them. */
	const qint64 from = QDateTime(m_first, QTime(0, 0)).toSecsSinceEpoch();
	const qint64 to = QDateTime(m_first.addMonths(1), QTime(0, 0)).toSecsSinceEpoch();

	m_filling = true;
	m_month->setCurrentPage(m_first.year(), m_first.month());
	m_month->setSelectedDate(chosen);
	m_filling = false;
	for (const QDate &d : m_marked)
		m_month->setDateTextFormat(d, QTextCharFormat());
	m_marked.clear();
	m_items.clear();
	if (fzn_rpc_agenda(&m_rpc->c, from, to, found, ROWS_MAX, &count, &total) != FZN_RPC_OK) {
		m_list->clear();
		m_more.clear();
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		return false;
	}
	for (i = 0; i < count; i++) {
		const fzn_rpc_agenda_row_t &r = found[i];
		item it;

		it.start = r.start;
		it.end = r.end;
		it.all_day = r.all_day != 0;
		it.cancelled = r.cancelled != 0;
		it.type = r.type;
		it.id = QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(r.id), 32).toHex());
		it.title = r.title_len ? QString::fromUtf8(r.title, (int)r.title_len) : QStringLiteral("(untitled)");
		m_items << it;
		/* A DAY IS BOLD for what will happen on it; a cancelled meeting
		 * is listed on its day, sec 1661, and takes none. */
		if (!it.cancelled)
			for (const QDate &d : days_of(it))
				if (!m_marked.contains(d))
					m_marked << d;
	}
	/* AND A PHONE'S OWN, sec 1933, put among them by their times. */
	if (m_outside) {
		for (const fzn_outside_event &o : m_outside(from, to)) {
			item it;

			if (o.end < from || o.start >= to)
				continue;
			it.start = o.start;
			it.end = o.end < o.start ? o.start : o.end;
			it.all_day = o.all_day;
			it.cancelled = false;
			it.type = -1;
			it.title = o.title.isEmpty() ? QStringLiteral("(untitled)") : o.title;
			it.calendar = o.calendar;
			m_items << it;
			for (const QDate &d : days_of(it))
				if (!m_marked.contains(d))
					m_marked << d;
		}
		std::stable_sort(m_items.begin(), m_items.end(), [](const item &a, const item &b) { return a.start < b.start; });
	}
	std::sort(m_marked.begin(), m_marked.end());
	for (const QDate &d : m_marked) {
		QTextCharFormat bold;

		bold.setFontWeight(QFont::Bold);
		m_month->setDateTextFormat(d, bold);
	}
	m_more = count < total ? QStringLiteral("%1 of %2 this month shown.").arg(count).arg(total) : QString();
	fill_day();
	return true;
}

bool fzn_calendar_view::refresh()
{
	return show_day(m_month->selectedDate());
}

void fzn_calendar_view::fill_day()
{
	const QDate day = m_month->selectedDate();

	m_list->clear();
	for (const item &it : m_items) {
		if (!days_of(it).contains(day))
			continue;
		const QDateTime start = QDateTime::fromSecsSinceEpoch(it.start).toLocalTime();
		const QDateTime end = QDateTime::fromSecsSinceEpoch(it.end).toLocalTime();
		QString when;

		if (it.all_day)
			when = QStringLiteral("All day");
		else if (it.end == it.start)
			when = start.toString(QStringLiteral("HH:mm"));
		else
			when = QStringLiteral("%1–%2").arg(start.toString(QStringLiteral("HH:mm")),
			                                        end.toString(QStringLiteral("HH:mm")));
		/* AN ADDRESS-BOOK ENTRY's BIRTHDAY, sec 1648: its name says whose. */
		auto *row = new QListWidgetItem(QStringLiteral("%1  %2").arg(
		        when, it.type == 5 ? QStringLiteral("%1's birthday").arg(it.title) : it.title));
		/* FROM A CALENDAR OUTSIDE, sec 1933: named, and kept where it came from. */
		if (it.type < 0) {
			row->setText(QStringLiteral("%1  (%2)").arg(row->text(), it.calendar));
			row->setToolTip(QStringLiteral("From the phone's calendar %1: change it there.").arg(it.calendar));
		}
		if (it.cancelled)
			strike(row);
		row->setData(Qt::UserRole, it.id);
		m_list->addItem(row);
	}
	m_status->setText(!m_more.isEmpty() ? m_more : m_list->count() ? QString() : QStringLiteral("Nothing on this day."));
}

bool fzn_calendar_view::open_row(int row)
{
	const QListWidgetItem *item = m_list->item(row);
	const QString id = item ? item->data(Qt::UserRole).toString() : QString();

	if (id.isEmpty())
		return false;
	if (m_open)
		m_open(id);
	return true;
}

QDate fzn_calendar_view::chosen() const
{
	return m_month->selectedDate();
}

QList<QDate> fzn_calendar_view::marked() const
{
	return m_marked;
}

QStringList fzn_calendar_view::rows() const
{
	QStringList out;
	int i;

	for (i = 0; i < m_list->count(); i++)
		out << m_list->item(i)->text();
	return out;
}

QString fzn_calendar_view::status() const
{
	return m_status->text();
}
