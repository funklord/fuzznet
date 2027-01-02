/* See place_notice.h. */
#include "place_notice.h"
#include "host_names.h"
#include "plain_label.h"
#include "rpc_ask.h"
#include "own_way.h"
#include "tab_as_read.h"

#include <qtkit/qtkit_announce.h>

#include <QBoxLayout>
#include <QDateTime>
#include <QLocale>
#include <QObject>
#include <QPushButton>
#include <QResizeEvent>
#include <QStringList>
#include <QTimer>

#include <string.h>

/* SO MANY PEOPLE ARE NAMED, and the rest counted: whoever sees where one is, is what matters most
 * here, and a list of forty hides them all. */
enum { NAMED = 3 };

static QString joined(const QStringList &all)
{
	QString said = all.first();

	for (int i = 1; i < all.size(); i++)
		said = (i + 1 < all.size() ? QObject::tr("%1, %2") : QObject::tr("%1 and %2")).arg(said, fzn_own_way(all[i]));
	return said;
}

/* WHO SEES IT, the exactest first. */
static QString seen_by(struct fzn_gui_rpc *rpc)
{
	fzn_rpc_peer_list_resp_t peers;
	QStringList exact, coarse;
	int more = 0;

	memset(&peers, 0, sizeof peers);
	const bool read = fzn_rpc_peer_list(&rpc->c, &peers) == FZN_RPC_OK && fzn_rpc_peer_shares(&rpc->c, &peers) == FZN_RPC_OK;
	for (int pass = 0; read && pass < 2; pass++)
		for (size_t i = 0; i < peers.count; i++) {
			const fzn_rpc_peer_list_entry_t &e = peers.entries[i];
			const bool whole = e.share_precision == FZN_RPC_LOCATION_PRECISION_EXACT;

			if (!e.share_location || e.state != FZN_RPC_CONTACT_ACTIVE || whole != (pass == 0))
				continue;
			if (exact.size() + coarse.size() < NAMED)
				(whole ? exact : coarse) << QString::fromUtf8(e.name, (int)e.name_len);
			else
				more++;
		}
	fzn_rpc_peer_list_release(&peers);
	/* UNREAD IS SAID: nobody named would read as nobody seeing it. */
	if (!read)
		return QObject::tr("Who can see it could not be read.");
	if (exact.isEmpty() && coarse.isEmpty())
		return QObject::tr("Your other devices can ask for it, and nobody else.");
	QStringList said;
	if (!exact.isEmpty())
		said << QObject::tr("%1 can see exactly where it is.").arg(joined(exact));
	if (!coarse.isEmpty())
		said << QObject::tr("%1 can see roughly where it is.").arg(joined(coarse));
	if (more)
		said << QObject::tr("%n more can see it too.", nullptr, more);
	return said.join(QLatin1Char(' '));
}

/* WHICH DEVICE TURNED IT ON, and when. Empty where the node does not say, which one from before
 * sec 2197 does not. */
static QString turned_on_by(struct fzn_gui_rpc *rpc)
{
	fzn_rpc_setting_by_t by;

	if (fzn_rpc_setting_by(&rpc->c, "location.enabled", &by) != FZN_RPC_OK)
		return QString();
	/* NOBODY DID: the program's own default. */
	if (!by.at)
		return QObject::tr("This program does so until told not to.");
	const QString when = QLocale().toString(QDateTime::fromSecsSinceEpoch((qint64)by.when), QLocale::ShortFormat);
	if (by.own)
		return QObject::tr("That was turned on here, %1.").arg(when);
	const QString key = QString::fromLatin1(by.setter), name = fzn_host_names(&rpc->c, { key }).value(key.left(16));
	return name.isEmpty()
	               ? QObject::tr("A device unknown to this one (%1) turned that on, %2.").arg(key.left(8), when)
	               : QObject::tr("%1 turned that on, %2.").arg(fzn_own_way(name), when);
}

static bool read_words(struct fzn_gui_rpc *rpc, QString *text)
{
	fzn_rpc_location_status_resp_t now;

	text->clear();
	if (fzn_rpc_location_status(&rpc->c, &now) != FZN_RPC_OK)
		return false;
	if (!now.configured)
		return true;
	QStringList said{ QObject::tr("This device keeps a record of where it is.") };
	const QString by = turned_on_by(rpc);
	if (!by.isEmpty())
		said << by;
	said << seen_by(rpc);
	*text = said.join(QLatin1Char(' '));
	return true;
}

bool fzn_place_notice_read(fzn_notebook_view_ask_t ask, void *ask_ctx, QString *text)
{
	fzn_gui_rpc rpc;

	fzn_gui_rpc_init(&rpc, ask, ask_ctx);
	return read_words(&rpc, text);
}

fzn_place_notice::fzn_place_notice(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QFrame(parent), m_rpc(new fzn_gui_rpc)
{
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	setFrameShape(QFrame::StyledPanel);
	m_text = fzn_plain_label(this);
	m_text->setWordWrap(true);
	m_change = new QPushButton(tr("Stop or change it"), this);
	m_change->setAccessibleName(tr("Stop keeping where this device is, or change who sees it"));
	m_row = new QBoxLayout(QBoxLayout::LeftToRight, this);
	m_row->addWidget(m_text, 1);
	m_row->addWidget(m_change, 0, Qt::AlignRight | Qt::AlignVCenter);
	connect(m_change, &QPushButton::clicked, [this]() { (void)open(); });
	m_change->hide();
	hide();
	/* ALSO WHILE HIDDEN, as that is when it has something new to say. */
	m_again = new QTimer(this);
	m_again->setInterval(FZN_PLACE_NOTICE_EVERY_MS);
	connect(m_again, &QTimer::timeout, [this]() { (void)refresh(); });
	m_again->start();
	fzn_tab_as_read(this);
}

fzn_place_notice::~fzn_place_notice() { delete m_rpc; }

bool fzn_place_notice::refresh()
{
	QString said;

	if (!read_words(m_rpc, &said))
		return false;
	if (said == m_text->text())
		return true;
	const bool began = m_text->text().isEmpty();
	m_text->setText(said);
	setAccessibleName(said);
	setVisible(!said.isEmpty());
	lay();
	/* HEARD AS IT BEGINS by somebody who cannot see it appear. */
	if (began)
		qtkit_announce(this, said);
	return true;
}

void fzn_place_notice::on_open(std::function<void()> open)
{
	m_open = std::move(open);
	m_change->setVisible(static_cast<bool>(m_open));
	lay();
}

bool fzn_place_notice::open()
{
	if (!m_open)
		return false;
	m_open();
	return true;
}

QString fzn_place_notice::text() const { return m_text->text(); }

void fzn_place_notice::resizeEvent(QResizeEvent *event)
{
	QFrame::resizeEvent(event);
	lay();
}

/* THE BUTTON BENEATH where beside the words it would take more than a third of the width. */
void fzn_place_notice::lay()
{
	const QBoxLayout::Direction want = !m_change->isHidden() && 3 * m_change->sizeHint().width() > contentsRect().width()
	                                           ? QBoxLayout::TopToBottom
	                                           : QBoxLayout::LeftToRight;

	if (m_row->direction() != want)
		m_row->setDirection(want);
}
