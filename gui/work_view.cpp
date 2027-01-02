/*
 * The estate's long work, as a person looks in on it: work_view.h,
 * project.md sec 1705.
 */
#include "work_view.h"
#include "ask_aside.h"
#include "keep_place.h"
#include "metered_notice.h"
#include "phone_layout.h"
#include "plain_label.h"
#include "own_way.h"
#include <qtkit/qtkit_announce.h>
#include <qtkit/qtkit_list.h>
#include "rpc_ask.h"
#include "tab_as_read.h"

#include <QDateTime>
#include <QFont>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QResizeEvent>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <algorithm>

#include <string.h>

/* WHAT THE BUTTON DOES FOR A ROW, kept in its UserRole; a fetch's root in
 * the next. */
enum { STOPS_NOTHING = 0, STOPS_ADD = 1, STOPS_FETCH = 2, GETS_NOW = 3 };
/* A ROW's PLACE, its device's words and its own: what a refresh keeps
 * chosen, "Not reached" under one device not being another's. */
#define ROLE_PLACE (Qt::UserRole + 2)

static void place_of(QTreeWidgetItem *item)
{
	QTreeWidgetItem *up = item->parent();

	item->setData(0, ROLE_PLACE, up ? up->text(0) + QLatin1Char('\n') + item->text(0) : item->text(0));
}

fzn_work_view::fzn_work_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc), m_aside(new fzn_ask_aside(this, ask, ask_ctx))
{
	fzn_phone_layout_watch(this);
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);
	/* HEARD TOO, sec 2450, by who cannot see it change. */
	qtkit_announce_changes(m_status);
	m_waits = new fzn_metered_line(&m_rpc->c, this, [this]() { (void)refresh(); });
	m_tree = new QTreeWidget(this);
	m_tree->setColumnCount(3);
	m_tree->setHeaderLabels({ tr("Work"), tr("How far"), tr("Since") });
	m_tree->setAccessibleName(tr("What each device of the estate is doing that runs long"));
	m_tree->header()->setStretchLastSection(false);
	m_tree->header()->setSectionResizeMode(0, QHeaderView::Stretch);
	m_tree->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
	m_tree->header()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
	auto *again = new QPushButton(tr("Refresh"), this);
	again->setAccessibleName(tr("Ask every device again"));
	/* A FILE BEING ADDED HERE, CANCELLED (sec 1802): long work a person
	 * started is work they can stop, and this view was the one place that
	 * showed it running with no way to. Other work stops by its own verbs,
	 * and on another device by that device. A FETCH HERE, STOPPED (sec
	 * 1810): the button says which the row chosen is. */
	m_cancel = new QPushButton(tr("Cancel adding"), this);
	m_cancel->setAccessibleName(tr("Stop adding the file chosen"));
	m_cancel->setEnabled(false);
	auto *buttons = new QHBoxLayout;
	buttons->addWidget(m_cancel);
	buttons->addWidget(again);
	buttons->addStretch(1);
	auto *col = new QVBoxLayout(this);
	col->addWidget(m_status);
	col->addWidget(m_waits);
	col->addWidget(m_tree, 1);
	col->addLayout(buttons);
	connect(again, &QPushButton::clicked, [this]() { (void)refresh(); });
	connect(m_cancel, &QPushButton::clicked, [this]() { (void)cancel(); });
	connect(m_tree, &QTreeWidget::currentItemChanged,
	        [this](QTreeWidgetItem *now, QTreeWidgetItem *) {
		        const int stops = now ? now->data(0, Qt::UserRole).toInt() : 0;
		        m_cancel->setEnabled(stops != 0);
		        if (stops == STOPS_FETCH) {
			        m_cancel->setText(tr("Stop fetching"));
			        m_cancel->setAccessibleName(tr("Stop fetching the file chosen; what arrived goes"));
		        } else if (stops == GETS_NOW) {
			        m_cancel->setText(tr("Get it now"));
			        m_cancel->setAccessibleName(tr("Get the file chosen now, without waiting for Wi-Fi"));
		        } else if (stops == STOPS_ADD) {
			        m_cancel->setText(tr("Cancel adding"));
			        m_cancel->setAccessibleName(tr("Stop adding the file chosen"));
		        }
	        });
	fzn_tab_as_read(this);
}

fzn_work_view::~fzn_work_view()
{
	delete m_aside;
	delete m_rpc;
}

/* A KIND OF WORK in a person's words, its own words where this client does
 * not know it. ADDING AND CHECKING WORDED TOO, sec 1721: an add read as its
 * file's bare name, saying nothing of what was done to it. */
static QString kind_words(const char *kind, const char *unit, const QString &said)
{
	const QString what = fzn_own_way(said);

	if (!strcmp(kind, "adding"))
		return !strcmp(unit, "files") ? QObject::tr("Files waiting to be added")
		                              : QObject::tr("Adding %1").arg(what);
	if (!strcmp(kind, "checking"))
		return QObject::tr("Checking %1 is whole").arg(what);
	if (!strcmp(kind, "looking"))
		return QObject::tr("Looking at the library");
	/* THE LIBRARY'S, thousands of them, or one long file's own line (sec 2205). */
	if (!strcmp(kind, "keeping"))
		return !strcmp(unit, "files") ? QObject::tr("Keeping copies of the library's files")
		                              : QObject::tr("Keeping a copy of %1").arg(what);
	if (!strcmp(kind, "fetching"))
		return QObject::tr("Fetching %1").arg(what);
	/* FOR A CONNECTION, sec 2400: this device's, or that of the one that has the file. ITS NAME
	 * FIRST, as a phone's width cuts the end. */
	if (!strcmp(kind, "waiting"))
		return !strcmp(unit, "files") && said == QLatin1String("copies of the library's files")
		               ? QObject::tr("Copies of the library's files wait for Wi-Fi")
		               : QObject::tr("%1 waits for Wi-Fi").arg(what);
	if (!strcmp(kind, "waiting-there"))
		return QObject::tr("%1 waits for the Wi-Fi of the device that has it").arg(what);
	if (!strcmp(kind, "importing"))
		return QObject::tr("Importing %1").arg(what);
	if (!strcmp(kind, "exporting"))
		return QObject::tr("Exporting %1").arg(what);
	if (!strcmp(kind, "backing-up"))
		return QObject::tr("Backing up this device into %1").arg(what);
	if (!strcmp(kind, "restoring"))
		return QObject::tr("Restoring this device from %1").arg(what);
	if (!strcmp(kind, "removing"))
		return QObject::tr("Removing copies another copy trumps");
	return what.isEmpty() ? QString::fromUtf8(kind) : what;
}

/* HOW FAR, as a person reads it: a share where the whole is known, with its
 * count; files counted as files, pieces of a file as a share alone. */
static QString how_far(const fzn_rpc_job_t &j)
{
	/* AN IMPORT's WHOLE IS NOT KNOWN until it ends: what is read so far. */
	if (!j.total && !strcmp(j.kind, "importing"))
		return QObject::tr("%n read", nullptr, (int)j.done);
	if (!j.total)
		return QString();
	const int per = (int)(j.done * 100u / j.total);
	if (!strcmp(j.unit, "files"))
		return j.done ? QObject::tr("%1% (%2 of %3)").arg(per).arg(j.done).arg(j.total)
		              : QObject::tr("%n waiting", nullptr, (int)j.total);
	/* ENTRIES BY COUNT alone, short enough to leave a phone its names. */
	if (!strcmp(j.unit, "entries"))
		return QObject::tr("%1 of %2").arg(j.done).arg(j.total);
	return QObject::tr("%1%").arg(per);
}

/* SINCE WHEN, in minutes or hours ago. */
static QString since_words(uint64_t since)
{
	const qint64 now = QDateTime::currentSecsSinceEpoch();

	if (!since || (qint64)since > now)
		return QString();
	const qint64 ago = now - (qint64)since;
	return ago < 60 ? QObject::tr("just now") : ago < 3600 ? QObject::tr("%1 min").arg(ago / 60)
	                                                       : QObject::tr("%1 h").arg(ago / 3600);
}

/* ONE THING A DEVICE DOES, in the words of its row. */
struct work_row {
	QString what, far, since;
	bool waits;
	int stops;
	QByteArray root;
};

/* A DEVICE's WORK as it was last said. */
struct fzn_work_view::device {
	QByteArray key; /* its public key; none for this device */
	QString name;
	enum { ASKING, SAID, SILENT } state = ASKING;
	QVector<work_row> rows;
};

struct reading {
	QVector<work_row> rows;
	bool here; /* this device, whose running add can be cancelled */
};

static int one_job(void *ctx, const fzn_rpc_job_t *j)
{
	auto *r = (struct reading *)ctx;

	/* THE ADD RUNNING HERE, in leaves -- not the line counting those
	 * waiting, which is in files. */
	r->rows.append({ kind_words(j->kind, j->unit, QString::fromUtf8(j->what)), how_far(*j), since_words(j->since),
	                 !strncmp(j->kind, "waiting", 7),
	                 r->here && !strcmp(j->kind, "adding") && !strcmp(j->unit, "leaves") ? STOPS_ADD
	                 : r->here && !strcmp(j->kind, "fetching") && j->has_root        ? STOPS_FETCH
	                 : r->here && !strncmp(j->kind, "waiting", 7) && j->has_root     ? GETS_NOW
	                                                                                 : STOPS_NOTHING,
	                 j->has_root ? QByteArray((const char *)j->root, sizeof j->root) : QByteArray() });
	return 1;
}

bool fzn_work_view::refresh()
{
	auto *siblings = new fzn_gui_siblings;
	struct reading here = { {}, true };
	std::vector<device> now(1);

	now[0].name = tr("This device");
	now[0].state = fzn_rpc_jobs(&m_rpc->c, nullptr, one_job, &here) == FZN_RPC_OK ? device::SAID : device::SILENT;
	const bool answered = now[0].state == device::SAID || m_rpc->c.answered;
	now[0].rows = here.rows;
	/* THIS DEVICE FIRST, then each of the estate's others, with what it said
	 * last until it is asked again. */
	if (fzn_gui_sibling_list(&m_rpc->c, siblings) == FZN_RPC_OK)
		for (const fzn_rpc_sibling_entry_t &e : siblings->entries) {
			device d;

			d.key = QByteArray((const char *)e.host_pubkey, sizeof e.host_pubkey);
			for (const device &was : m_devices)
				if (was.key == d.key)
					d = was;
			d.name = e.name_len ? QString::fromUtf8(e.name, (int)e.name_len)
			                    : tr("A device %1").arg(QString::fromLatin1(d.key.left(4).toHex()));
			now.push_back(d);
		}
	delete siblings;
	m_devices = std::move(now);
	fzn_keep_answer::drop(m_status);
	m_waits->refresh();
	show_devices();
	/* AND EACH ASKED, sec 2202: a device that is slow, or away, held the window
	 * for its whole answer, one after another, at every look. */
	if (!m_aside->busy()) {
		m_to_ask.clear();
		for (const device &d : m_devices)
			if (!d.key.isEmpty())
				m_to_ask.append(d.key);
		ask_next();
	}
	return answered;
}

/* ONE DEVICE AT A TIME, off the window's thread, shown as each answers. */
void fzn_work_view::ask_next()
{
	if (m_to_ask.isEmpty())
		return;
	const QByteArray key = m_to_ask.takeFirst();

	const auto work = [this, key](fzn_gui_rpc *rpc) -> std::function<void()> {
		struct reading r = { {}, false };
		const bool said = fzn_rpc_jobs(&rpc->c, (const uint8_t *)key.constData(), one_job, &r) == FZN_RPC_OK;

		return [this, key, said, rows = r.rows]() {
			for (device &d : m_devices)
				if (d.key == key) {
					d.state = said ? device::SAID : device::SILENT;
					d.rows = said ? rows : QVector<work_row>();
				}
			show_devices();
			ask_next();
		};
	};
	if (!m_aside->start(work))
		m_to_ask.clear(); /* no thread to be had: the next look asks */
}

bool fzn_work_view::asking() const { return m_aside->busy(); }

void fzn_work_view::ask_from_threads(bool safe) { m_aside->ask_from_threads(safe); }

void fzn_work_view::show_devices()
{
	int running = 0, busy = 0, waiting = 0;
	/* THE ROW CHOSEN KEPT, as every list keeps it (sec 1225): each poll
	 * dropped it (fuzzypickles' a11y walk). */
	qtkit_keep_place kept(m_tree, 0, ROLE_PLACE);

	m_tree->clear();
	for (const device &d : m_devices) {
		auto *head = new QTreeWidgetItem(m_tree);
		QFont bold = head->font(0);

		bold.setBold(true);
		head->setFont(0, bold);
		head->setText(0, d.name);
		head->setFirstColumnSpanned(true);
		place_of(head);
		for (const work_row &r : d.rows) {
			waiting += r.waits;
			auto *item = new QTreeWidgetItem(head);

			item->setText(0, r.what);
			item->setText(1, r.far);
			item->setText(2, r.since);
			item->setToolTip(0, r.what);
			place_of(item);
			item->setData(0, Qt::UserRole, r.stops);
			if (!r.root.isEmpty())
				item->setData(0, Qt::UserRole + 1, r.root);
		}
		if (d.rows.isEmpty()) {
			/* NOT REACHED is said, not left out. */
			auto *item = new QTreeWidgetItem(head);

			item->setText(0, d.state == device::SAID     ? tr("Nothing running")
			                 : d.state == device::ASKING ? tr("Asking...")
			                 : d.key.isEmpty()           ? tr("Not answering")
			                                             : tr("Not reached"));
			place_of(item);
		}
		/* WHAT WAITS IS NO WORK UNDER WAY, sec 2400. */
		const int works = (int)std::count_if(d.rows.begin(), d.rows.end(), [](const work_row &r) { return !r.waits; });
		running += works;
		busy += works ? 1 : 0;
		head->setExpanded(true);
	}
	m_summary = !running   ? QString()
	            : busy > 1 ? tr("Working: %1 things on %2 devices").arg(running).arg(busy)
	            : running > 1 ? tr("Working: %1 things").arg(running)
	                          : tr("Working: 1 thing");
	/* WHAT AN ACT CAME TO stands while the others answer, and goes at the next look. */
	fzn_keep_answer answer(m_status);
	const bool asked = std::none_of(m_devices.begin(), m_devices.end(), [](const device &d) { return d.state == device::ASKING; });
	m_status->setText(running ? m_summary + QStringLiteral(".")
	                  : waiting && asked ? tr("Nothing is running; some files wait.")
	                  : asked       ? tr("Nothing is running anywhere.")
	                                : tr("Asking each device..."));
	answer.restore();
}

/* THE ADD RUNNING HERE NOW, in the words of its row. */
static int adding_now(void *ctx, const fzn_rpc_job_t *j)
{
	if (!strcmp(j->kind, "adding") && !strcmp(j->unit, "leaves"))
		*static_cast<QString *>(ctx) = kind_words(j->kind, j->unit, QString::fromUtf8(j->what));
	return 1;
}

bool fzn_work_view::cancel()
{
	const QTreeWidgetItem *chosen = m_tree->currentItem();

	const int stops = chosen ? chosen->data(0, Qt::UserRole).toInt() : STOPS_NOTHING;

	if (stops == STOPS_NOTHING)
		return false;
	const QString what = chosen->text(0);
	if (stops == GETS_NOW) {
		const QByteArray root = chosen->data(0, Qt::UserRole + 1).toByteArray();
		fzn_rpc_blob_fetch_resp_t out;

		if (root.size() != FZN_RPC_BLOB_HASH_LEN
		    || fzn_rpc_blob_fetch(&m_rpc->c, (const uint8_t *)root.constData(), &out) != FZN_RPC_OK) {
			m_status->setText(tr("Not asked for: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
			return false;
		}
		(void)refresh();
		m_status->setText(tr("It comes now, without waiting for Wi-Fi."));
		return true;
	}
	if (stops == STOPS_FETCH) {
		const QByteArray root = chosen->data(0, Qt::UserRole + 1).toByteArray();

		if (root.size() != FZN_RPC_BLOB_HASH_LEN
		    || fzn_rpc_file_remove(&m_rpc->c, (const uint8_t *)root.constData()) != FZN_RPC_OK) {
			m_status->setText(tr("Not stopped: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
			return false;
		}
		(void)refresh();
		m_status->setText(tr("Stopped: %1; what had arrived is gone.").arg(what));
		return true;
	}
	/* THE ONE CHOSEN, sec 2199: the node cancels whichever file it adds now, and
	 * one of several is over in the seconds a person takes to press this. */
	QString running;

	if (fzn_rpc_jobs(&m_rpc->c, nullptr, adding_now, &running) == FZN_RPC_OK && running != what) {
		(void)refresh();
		m_status->setText(tr("Nothing was cancelled: this was over by then. %1").arg(what));
		return false;
	}
	if (fzn_rpc_blob_add_cancel_now(&m_rpc->c) != FZN_RPC_OK) {
		m_status->setText(tr("Not cancelled: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
		return false;
	}
	(void)refresh();
	m_status->setText(tr("Cancelled: %1.").arg(what));
	return true;
}

bool fzn_work_view::choose_row(int device, int job)
{
	QTreeWidgetItem *d = m_tree->topLevelItem(device);

	if (!d || !d->child(job))
		return false;
	m_tree->setCurrentItem(d->child(job));
	return true;
}

bool fzn_work_view::can_cancel() const { return m_cancel->isEnabled(); }

QString fzn_work_view::summary() const { return m_summary; }
QString fzn_work_view::status() const { return m_status->text(); }

QStringList fzn_work_view::rows() const
{
	QStringList out;

	for (int i = 0; i < m_tree->topLevelItemCount(); i++) {
		const QTreeWidgetItem *d = m_tree->topLevelItem(i);

		out << d->text(0);
		for (int k = 0; k < d->childCount(); k++) {
			const QTreeWidgetItem *j = d->child(k);
			QStringList cells({ j->text(0) });

			if (!j->text(1).isEmpty())
				cells << j->text(1);
			out << QStringLiteral("  ") + cells.join(QStringLiteral(" | "));
		}
	}
	return out;
}

void fzn_work_view::set_narrow(bool narrow)
{
	m_narrow_pinned = true;
	m_narrow = narrow;
	m_tree->setColumnHidden(2, narrow);
}

void fzn_work_view::resizeEvent(QResizeEvent *event)
{
	QWidget::resizeEvent(event);
	if (!m_narrow_pinned && fzn_phone_layout(event->size().width()) != m_narrow) {
		m_narrow = !m_narrow;
		m_tree->setColumnHidden(2, m_narrow);
	}
}
