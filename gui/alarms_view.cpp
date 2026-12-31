/* What is wrong on the estate's machines: gui/alarms_view.h, sec 1817. */
#include "alarms_view.h"
#include "answer_near.h"
#include <qtkit/qtkit_sheet.h>
#include "count_words.h"
#include "host_names.h"
#include "keep_place.h"
#include "phone_layout.h"
#include "plain_label.h"

#include "rpc_ask.h"

#include <QDateTime>
#include <QFont>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLocale>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>

#include <algorithm>

fzn_alarms_view::fzn_alarms_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc)
{
	fzn_phone_layout_watch(this);
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);

	m_table = new QTableWidget(0, 3, this);
	m_table->setHorizontalHeaderLabels({ tr("Machine"), tr("What is wrong"), tr("Since") });
	m_table->verticalHeader()->hide();
	m_table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
	m_table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
	m_table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
	m_table->setWordWrap(true);
	m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
	m_table->setSelectionMode(QAbstractItemView::SingleSelection);
	m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
	m_table->setAccessibleName(tr("What is wrong on the machines"));
	m_seen = new QPushButton(tr("Mark seen"), this);
	m_seen->setToolTip(tr("Quiets it here and on every machine; it still goes only when the problem does"));
	m_refresh = new QPushButton(tr("Refresh"), this);
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);

	auto *buttons = new QHBoxLayout;
	buttons->addWidget(m_seen);
	buttons->addWidget(m_refresh);
	buttons->addStretch(1);
	auto *col = new QVBoxLayout(this);
	col->addWidget(m_table, 1);
	col->addLayout(buttons);
	col->addWidget(m_status);

	connect(m_table, &QTableWidget::currentCellChanged, [this](int r, int, int, int) {
		select(r);
		if (!m_filling)
			read_alone(r);
	});
	qtkit_choose_by_screen_reader(m_table, nullptr);
	connect(m_seen, &QPushButton::clicked, [this]() { mark_seen(); });
	connect(m_refresh, &QPushButton::clicked, [this]() { refresh(); });
	select(-1);
	fzn_answer_near(this, m_status);
}

fzn_alarms_view::~fzn_alarms_view() { delete m_rpc; }

static void gather(void *ctx, const fzn_rpc_alarm_t *a)
{
	static_cast<QList<fzn_rpc_alarm_t> *>(ctx)->append(*a);
}

/* THE MACHINE AN ALARM IS ABOUT, sec 2198: the silent one, not the one that says so. */
static QString about_of(const fzn_rpc_alarm_t &a)
{
	char about[17];

	(void)fzn_rpc_alarm_about(&a, about);
	return QString::fromLatin1(about);
}

/* HOW BAD, in a word: a colour alone says nothing to a screen reader or to a
 * person who cannot tell red from green. */
static QString level_word(const QString &level)
{
	if (level == QLatin1String("critical"))
		return QObject::tr("Critical");
	if (level == QLatin1String("error"))
		return QObject::tr("Error");
	if (level == QLatin1String("warning"))
		return QObject::tr("Warning");
	return QObject::tr("Note");
}

static int level_rank(const QString &level)
{
	return level == QLatin1String("critical") ? 0 : level == QLatin1String("error") ? 1
	                                             : level == QLatin1String("warning") ? 2
	                                                                                 : 3;
}

bool fzn_alarms_view::refresh()
{
	QList<fzn_rpc_alarm_t> got;
	fzn_keep_answer answer(m_status);

	if (fzn_rpc_alarm_list(&m_rpc->c, gather, &got) != FZN_RPC_OK) {
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		fzn_keep_answer::said(m_status);
		return m_rpc->c.answered;
	}
	QSet<QString> keys;
	for (const fzn_rpc_alarm_t &a : got)
		keys << QString::fromLatin1(a.host) << about_of(a);
	/* NAMES KEPT, sec 2007: asked again for a machine not asked of before,
	 * or once they are NAMES_KEPT_S old -- a name changes seldom, and asking
	 * every refresh cost a request a contact where one machine went unnamed. */
	static const qint64 NAMES_KEPT_S = 300;
	const qint64 now = QDateTime::currentSecsSinceEpoch();
	if (!m_named_for.contains(keys) || now - m_named_at >= NAMES_KEPT_S || now < m_named_at) {
		m_names = fzn_host_names(&m_rpc->c, QStringList(keys.begin(), keys.end()));
		m_named_for = keys;
		m_named_at = now;
	}
	QList<row> rows;
	for (const fzn_rpc_alarm_t &a : got)
		rows.append({ QString::fromLatin1(a.host), fzn_host_named(m_names, about_of(a)),
		              about_of(a) == QString::fromLatin1(a.host) ? QString() : fzn_host_named(m_names, QString::fromLatin1(a.host)),
		              QString::fromUtf8(a.subject),
		              QString::fromUtf8(a.level), QString::fromUtf8(a.text), about_of(a),
		              (qint64)a.since_s, a.seen != 0 });
	/* UNSEEN FIRST, then the worst, then the oldest: what needs a person on top. */
	std::stable_sort(rows.begin(), rows.end(), [](const row &x, const row &y) {
		if (x.seen != y.seen)
			return !x.seen;
		if (level_rank(x.level) != level_rank(y.level))
			return level_rank(x.level) < level_rank(y.level);
		return x.since_s < y.since_s;
	});
	/* THE SAME ROWS ARE LEFT AS THEY STAND, sec 2007: made again and
	 * measured for their heights at every refresh, 200 held the window. */
	if (rows == m_rows && m_table->rowCount() == (int)m_rows.size()) {
		said_rows();
		return true;
	}
	m_rows = rows;
	m_filling = true;
	/* THE ALARM CHOSEN KEPT BY ITS RAISER's KEY AND SUBJECT, sec 2025: kept
	 * by the machine's name, a refill chose that machine's first alarm,
	 * and Mark seen marked it. One gone leaves nothing chosen. */
	fzn_keep_place place(m_table, 0, Qt::UserRole);
	m_table->setRowCount((int)m_rows.size());
	for (int i = 0; i < m_rows.size(); i++) {
		const row &r = m_rows[i];
		const QDateTime since = QDateTime::fromSecsSinceEpoch(r.since_s);
		auto *machine = new QTableWidgetItem(r.host);
		auto *what = new QTableWidgetItem(tr("%1: %2").arg(level_word(r.level), r.text));
		auto *when = new QTableWidgetItem(QLocale().toString(since, QLocale::ShortFormat));
		what->setToolTip(r.by.isEmpty() ? r.subject : tr("%1, found by %2").arg(r.subject, r.by));
		if (!r.seen) {
			QFont bold = what->font();
			bold.setBold(true);
			machine->setFont(bold);
			what->setFont(bold);
			when->setFont(bold);
		}
		machine->setData(Qt::UserRole, r.key + QLatin1Char('\n') + r.subject);
		m_table->setItem(i, 0, machine);
		m_table->setItem(i, 1, what);
		m_table->setItem(i, 2, when);
	}
	m_table->resizeRowsToContents();
	place.restore();
	m_filling = false;
	said_rows();
	select(m_table->currentRow());
	return true;
}

/* THE STATUS LINE, of the rows on screen. */
void fzn_alarms_view::said_rows()
{
	const int n_unseen = unseen();
	if (m_rows.isEmpty())
		m_status->setText(tr("Nothing is wrong."));
	else if (n_unseen)
		m_status->setText(tr("%1 not yet seen. Each goes by itself once its machine finds the problem gone.")
		                          .arg(fzn_count_words(n_unseen, "alarm", "alarms")));
	else
		m_status->setText(tr("%1, all seen. Each goes by itself once its machine finds the problem gone.")
		                          .arg(fzn_count_words(m_rows.size(), "alarm", "alarms")));
	const int r = m_table->currentRow();
	if (r >= 0 && r < m_rows.size() && !m_alone.isEmpty() && m_rows[r].about == m_alone_on)
		m_status->setText(m_status->text() + QLatin1Char(' ') + m_alone);
	fzn_keep_answer::said(m_status);
}

/* WHAT WOULD GO WITH THE MACHINE, sec 2215: said of one that is critical or in error, a disk that
 * fails first of all, while there is still time. A node that cannot say adds nothing. */
void fzn_alarms_view::read_alone(int row)
{
	const bool said = !m_alone.isEmpty();

	m_alone_on.clear();
	m_alone.clear();
	if (row >= 0 && row < m_rows.size() && level_rank(m_rows[row].level) < 2) {
		const QByteArray host = QByteArray::fromHex(m_rows[row].about.toLatin1()).leftJustified(32, '\0', true);
		const size_t files = fzn_rpc_library_sole_of(&m_rpc->c, (const uint8_t *)host.constData());

		m_alone_on = m_rows[row].about;
		if (files)
			m_alone = tr("%1 alone has %2 of your library: get them on another device while it can still give them.")
			                  .arg(m_rows[row].host, fzn_count_words((long long)files, "file", "files"));
	}
	if (said || !m_alone.isEmpty())
		said_rows();
}

void fzn_alarms_view::select(int row)
{
	if (row >= 0 && row < m_table->rowCount() && m_table->currentRow() != row)
		m_table->setCurrentCell(row, 0);
	/* ONE ACT, so disabled rather than hidden (sec 1811). */
	m_seen->setEnabled(row >= 0 && row < m_rows.size() && !m_rows[row].seen);
}

bool fzn_alarms_view::mark_seen()
{
	const int r = m_table->currentRow();
	if (r < 0 || r >= m_rows.size() || m_rows[r].seen)
		return false;
	/* THE RAISER'S KEY, not its name: the name is for the person. */
	const QByteArray host = m_rows[r].key.toLatin1(), subject = m_rows[r].subject.toUtf8();
	const QString what = m_rows[r].text;
	if (fzn_rpc_alarm_seen(&m_rpc->c, host.constData(), subject.constData()) != FZN_RPC_OK) {
		const QString why = QString::fromUtf8(fzn_gui_rpc_silent(m_rpc));
		refresh();
		m_status->setText(tr("Not marked seen: %1").arg(why));
		return false;
	}
	refresh();
	m_status->setText(tr("Marked seen: %1. It still goes only when its machine finds the problem gone.").arg(what));
	return true;
}

QStringList fzn_alarms_view::rows() const
{
	QStringList out;
	for (const row &r : m_rows)
		out.append(QStringLiteral("%1: %2: %3%4").arg(r.host, level_word(r.level), r.text,
		                                                r.seen ? QStringLiteral(" (seen)") : QString()));
	return out;
}

int fzn_alarms_view::unseen() const
{
	int n = 0;
	for (const row &r : m_rows)
		n += r.seen ? 0 : 1;
	return n;
}

void fzn_alarms_view::answer_binary(int (*answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap,
                                                  size_t *reply_len),
                                    void *ctx)
{
	m_rpc->c.binary_answer = answer;
	m_rpc->c.binary_ctx = ctx;
}

QString fzn_alarms_view::status() const { return m_status->text(); }

QString fzn_alarms_notice(fzn_notebook_view_ask_t ask, void *ask_ctx)
{
	QString text;

	(void)fzn_alarms_notice_read(ask, ask_ctx, &text);
	return text;
}

bool fzn_alarms_notice_read(fzn_notebook_view_ask_t ask, void *ask_ctx, QString *text)
{
	fzn_gui_rpc rpc;
	QList<fzn_rpc_alarm_t> got, unseen;

	text->clear();
	fzn_gui_rpc_init(&rpc, ask, ask_ctx);
	if (fzn_rpc_alarm_list(&rpc.c, gather, &got) != FZN_RPC_OK)
		return rpc.c.answered;
	for (const fzn_rpc_alarm_t &a : got)
		if (!a.seen)
			unseen.append(a);
	if (unseen.isEmpty())
		return true;
	std::stable_sort(unseen.begin(), unseen.end(), [](const fzn_rpc_alarm_t &x, const fzn_rpc_alarm_t &y) {
		return level_rank(QString::fromLatin1(x.level)) < level_rank(QString::fromLatin1(y.level));
	});
	const QHash<QString, QString> names = fzn_host_names(&rpc.c, { about_of(unseen[0]) });
	const QString worst = QObject::tr("%1: %2: %3")
	                              .arg(fzn_host_named(names, about_of(unseen[0])),
	                                   level_word(QString::fromLatin1(unseen[0].level)),
	                                   QString::fromUtf8(unseen[0].text));
	*text = unseen.size() == 1 ? worst
	                           : QObject::tr("%1 not yet seen; the worst on %2")
	                                     .arg(fzn_count_words(unseen.size(), "alarm", "alarms"), worst);
	return true;
}
