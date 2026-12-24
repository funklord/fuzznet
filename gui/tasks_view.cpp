/* The tasks as a widget: gui/tasks_view.h, sec 1644. */
#include "tasks_view.h"
#include "keep_place.h"
#include "answer_near.h"
#include "open_on_tap.h"
#include "plain_label.h"
#include "rpc_ask.h"

#include <QApplication>
#include <QCheckBox>
#include <QDateTime>
#include <QHBoxLayout>
#include <QLabel>
#include <QListWidget>
#include <QLocale>
#include <QMouseEvent>
#include <QMetaObject>
#include <QPushButton>
#include <QVBoxLayout>

/* TASKS AT MOST: past it the rest are counted, not shown. */
#define ROWS_MAX 2000u

/* Where a row says whether its task is done, beside its id. */
#define ROLE_DONE (Qt::UserRole + 1)

fzn_tasks_view::fzn_tasks_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
        : QWidget(parent), m_rpc(new fzn_gui_rpc)
{
	auto *outer = new QVBoxLayout(this);
	auto *bar = new QHBoxLayout();

	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	m_all = new QCheckBox(QStringLiteral("Show done"), this);
	m_list = new QListWidget(this);
	/* A LONG TITLE WRAPS, sec 1650: at a phone's width it ran past the
	 * edge and the list scrolled sideways (fuzzypickles, 2026-12-03). */
	m_list->setWordWrap(true);
	m_list->setAccessibleName(QStringLiteral("Tasks"));
	m_toggle = new QPushButton(QStringLiteral("Mark done"), this);
	m_toggle->setEnabled(false);
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);
	bar->addWidget(m_all);
	bar->addStretch(1);
	bar->addWidget(m_toggle);
	outer->addLayout(bar);
	outer->addWidget(m_list, 1);
	outer->addWidget(m_status);
	connect(m_all, &QCheckBox::toggled, this, [this](bool all) { show_done(all); });
	connect(m_toggle, &QPushButton::clicked, this, [this]() { toggle_row(m_list->currentRow()); });
	/* ONE TAP OPENS A ROW, and a screen reader's choice, sec 1651 -- but
	 * not the tap that ticked its box: that click is the box's. */
	fzn_open_on_tap(m_list, [this](int row) {
		if (row == m_ticked_row && QDateTime::currentMSecsSinceEpoch() - m_ticked_at <= QApplication::doubleClickInterval())
			return;
		open_row(row);
	});
	/* EACH ROW's BOX MARKS IT DONE, or not done again, sec 1652, as a to-do
	 * list's does: a tap on it by finger or mouse, and a screen reader's
	 * toggle of a checkable item. Asked of the node once the click is over,
	 * since the answer reads the list again. */
	connect(m_list, &QListWidget::itemChanged, this, [this](QListWidgetItem *item) {
		const int row = m_list->row(item);

		if (m_filling || !item || (item->checkState() == Qt::Checked) == item->data(ROLE_DONE).toBool())
			return;
		m_ticked_row = row;
		m_ticked_at = QDateTime::currentMSecsSinceEpoch();
		/* THE TASK TICKED, BY ITS ID (sec 2025): a refresh before the
		 * queued ask ran put another task at that row. */
		const QString id = item->data(Qt::UserRole).toString(), title = item->text().trimmed();
		QMetaObject::invokeMethod(
		        this,
		        [this, id, title]() {
			        const int at = row_of(id);
			        if (at < 0)
				        m_status->setText(QStringLiteral("%1 is no longer listed; nothing was marked.").arg(title));
			        else
				        toggle_row(at);
		        },
		        Qt::QueuedConnection);
	});
	/* THE BOX's FINGER TARGET, sec 1658: Qt's indicator is drawn about
	 * 11 dp square on a phone, so a finger at its edge opened the row
	 * (fuzzypickles, 2026-12-04, at 1080 px). */
	m_list->viewport()->installEventFilter(this);
	/* THE BUTTON SAYS WHAT IT WILL DO to the row chosen. */
	connect(m_list, &QListWidget::currentRowChanged, this, [this](int row) {
		const QListWidgetItem *item = m_list->item(row);

		m_toggle->setEnabled(item != nullptr);
		m_toggle->setText(item && item->data(ROLE_DONE).toBool() ? QStringLiteral("Mark not done")
		                                                         : QStringLiteral("Mark done"));
	});
	/* AN ACT's ANSWER UNDER THE ACT, sec 1731. */
	fzn_answer_near(this, m_status);
}

bool fzn_tasks_view::eventFilter(QObject *watched, QEvent *event)
{
	const QEvent::Type type = event->type();

	if (watched != m_list->viewport()
	    || (type != QEvent::MouseButtonPress && type != QEvent::MouseButtonRelease
	        && type != QEvent::MouseButtonDblClick))
		return QWidget::eventFilter(watched, event);
	const auto *mouse = static_cast<QMouseEvent *>(event);
	const QPoint at = mouse->pos();
	const QModelIndex index = m_list->indexAt(at);
	const int row = index.isValid() ? index.row() : -1;
	QListWidgetItem *item = m_list->item(row);

	/* OUTSIDE THE TARGET, or another button: the list's own, and a
	 * release there forgets a press that began in it. */
	if (mouse->button() != Qt::LeftButton || !item || !(item->flags() & Qt::ItemIsUserCheckable)
	    || at.x() - m_list->visualRect(index).left() >= FZN_TASKS_BOX_PX) {
		if (type == QEvent::MouseButtonRelease)
			m_box_press = -1;
		return QWidget::eventFilter(watched, event);
	}
	/* INSIDE IT, the list sees nothing: neither Qt's own toggle in the
	 * drawn box nor the click that would open the row. The release ticks
	 * the box the press began on, through itemChanged as a toggle by a
	 * screen reader does. */
	if (type == QEvent::MouseButtonPress) {
		m_box_press = row;
	} else if (type == QEvent::MouseButtonRelease) {
		if (m_box_press == row)
			item->setCheckState(item->checkState() == Qt::Checked ? Qt::Unchecked : Qt::Checked);
		m_box_press = -1;
	}
	return true;
}

fzn_tasks_view::~fzn_tasks_view()
{
	delete m_rpc;
}

bool fzn_tasks_view::show_done(bool all)
{
	if (m_all->isChecked() != all) {
		/* The checkbox's own signal reads the list again. */
		m_all->setChecked(all);
		return true;
	}
	fzn_keep_answer::drop(m_status);
	return refresh();
}

bool fzn_tasks_view::refresh()
{
	static fzn_rpc_agenda_row_t found[ROWS_MAX];
	size_t count = 0, total = 0, i;
	const int keep = m_list->currentRow();
	/* THE TASK CHOSEN, BY ITS ID (sec 2025): kept by place, a task arriving
	 * above it put another under Mark done. Its title, to say it went. */
	const QListWidgetItem *chosen = m_list->item(keep);
	const QString keep_id = chosen ? chosen->data(Qt::UserRole).toString() : QString();
	const QString keep_title = chosen ? chosen->text().trimmed() : QString();
	const bool marked_here = !keep_id.isEmpty() && keep_id == m_marked_id;
	/* THE ANSWER TO THE PERSON's LAST ACT KEPT across a refresh, sec 1733,
	 * as sec 1225 keeps it in the other views. */
	fzn_keep_answer answer(m_status);

	m_filling = true;
	m_list->clear();
	m_filling = false;
	if (fzn_rpc_tasks(&m_rpc->c, m_all->isChecked() ? 1 : 0, found, ROWS_MAX, &count, &total) != FZN_RPC_OK) {
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		fzn_keep_answer::said(m_status); /* the view's own words, not an answer */
		return false;
	}
	for (i = 0; i < count; i++) {
		const fzn_rpc_agenda_row_t &r = found[i];
		/* THE TASK FIRST, ITS DUE DAY AFTER IT (sec 1800), as a list of
		 * conversations names the person before the line: a row read down a
		 * list is found by what it is. The due day given as its midnight in
		 * the host's zone; none said where there is none. */
		const QString title = r.title_len ? QString::fromUtf8(r.title, (int)r.title_len) : QStringLiteral("(untitled)");
		const QString text = r.all_day ? QStringLiteral("%1 -- due %2")
		                                         .arg(title, QLocale().toString(QDateTime::fromSecsSinceEpoch(r.start)
		                                                                                .toLocalTime()
		                                                                                .date(),
		                                                                        QStringLiteral("ddd d MMM")))
		                               : title;
		/* A SUBTASK INDENTED under its parent, sec 1669: eight levels at
		 * most so a deep list stays on a phone's screen, and said, an
		 * indent not being read aloud. */
		const int indent = r.depth > 8 ? 8 : r.depth;
		auto *row = new QListWidgetItem(QString(indent * 3, QLatin1Char(' ')) + text);

		if (r.depth)
			row->setData(Qt::AccessibleTextRole, QStringLiteral("Subtask, %1 down: %2").arg(r.depth).arg(text));

		row->setData(Qt::UserRole, QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(r.id), 32).toHex()));
		row->setData(ROLE_DONE, r.end != 0);
		row->setFlags(row->flags() | Qt::ItemIsUserCheckable);
		row->setCheckState(r.end ? Qt::Checked : Qt::Unchecked);
		m_filling = true;
		m_list->addItem(row);
		m_filling = false;
	}
	/* THE TASK KEPT BY ITS ID, wherever it now is (sec 2025). One the
	 * person just marked done leaves the list, and the next takes its
	 * place, as a person working down it wants (sec 1732); one gone
	 * otherwise -- done elsewhere, or taken out -- leaves nothing chosen,
	 * said, rather than the task that moved into its row. */
	const int found_at = row_of(keep_id);
	bool gone = false;
	m_marked_id.clear();
	if (found_at >= 0)
		m_list->setCurrentRow(found_at);
	else if (keep_id.isEmpty() || marked_here)
		m_list->setCurrentRow(!m_list->count() ? -1 : keep < 0 ? 0 : qMin(keep, m_list->count() - 1));
	else {
		m_list->setCurrentRow(-1);
		gone = true;
	}
	m_status->setText(total == 0       ? (m_all->isChecked() ? QStringLiteral("No tasks.")
	                                                         : QStringLiteral("Nothing to do."))
	                  : count < total ? QStringLiteral("%1 of %2 shown.").arg(count).arg(total)
	                                  : QString());
	/* SAID UNDER A KEPT ANSWER, sec 1733: with nothing chosen no press
	 * can go astray, so the person's last answer stands over it. */
	if (gone)
		m_status->setText(QStringLiteral("%1 is no longer listed, so no task is chosen.").arg(keep_title));
	answer.restore();
	return true;
}

int fzn_tasks_view::row_of(const QString &id) const
{
	int i;

	if (id.isEmpty())
		return -1;
	for (i = 0; i < m_list->count(); i++)
		if (m_list->item(i)->data(Qt::UserRole).toString() == id)
			return i;
	return -1;
}

bool fzn_tasks_view::open_row(int row)
{
	const QListWidgetItem *item = m_list->item(row);
	const QString id = item ? item->data(Qt::UserRole).toString() : QString();

	if (id.isEmpty())
		return false;
	if (m_open)
		m_open(id);
	return true;
}

bool fzn_tasks_view::toggle_row(int row)
{
	const QListWidgetItem *item = m_list->item(row);
	const QByteArray id = item ? QByteArray::fromHex(item->data(Qt::UserRole).toString().toLatin1()) : QByteArray();
	const bool done = item && !item->data(ROLE_DONE).toBool();

	if (id.size() != 32)
		return false;
	m_marked_id = item->data(Qt::UserRole).toString();
	if (fzn_rpc_task_done(&m_rpc->c, reinterpret_cast<const uint8_t *>(id.constData()), done ? 1 : 0)
	    != FZN_RPC_OK) {
		m_status->setText(QStringLiteral("The task was not marked: %1")
		                          .arg(m_rpc->c.error[0] ? QString::fromUtf8(m_rpc->c.error)
		                                                 : QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
		return false;
	}
	refresh();
	m_status->setText(done ? QStringLiteral("Marked done.") : QStringLiteral("Marked not done."));
	return true;
}

QStringList fzn_tasks_view::rows() const
{
	QStringList out;
	int i;

	/* THE BOX AS TEXT, `[ ]` or `[x]`, as the terminal shows a task. */
	for (i = 0; i < m_list->count(); i++)
		out << QStringLiteral("%1 %2").arg(m_list->item(i)->checkState() == Qt::Checked ? QStringLiteral("[x]")
		                                                                                : QStringLiteral("[ ]"),
		                                   m_list->item(i)->text());
	return out;
}

QString fzn_tasks_view::status() const
{
	return m_status->text();
}
