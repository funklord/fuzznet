/* Calls, as a widget: gui/call_view.h, sec 1142. */
#include "call_view.h"
#include <qtkit/qtkit_announce.h>
#include "compact.h"
#include "combo.h"
#include "plain_label.h"
#include <qtkit/qtkit_sheet.h>
#include "keep_place.h"

#include "rpc_ask.h"

#include <QByteArray>
#include <QCheckBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QListWidget>
#include <QPushButton>
#include <QVBoxLayout>
#include <QVector>

#include <string.h>

#define ROLE_ID (Qt::UserRole)
#define ROLE_STATE (Qt::UserRole + 1)

struct fzn_call_view::seen {
	QVector<QByteArray> ids;   /* each call's 16 hex */
	QVector<QString> who;      /* the other end, as said */
	QVector<uint8_t> state;    /* its state when last listed */
};

static QString failed_words(const fzn_gui_rpc *r)
{
	return QString::fromUtf8(fzn_gui_rpc_silent(r));
}

static QString kinds_words(uint8_t kinds)
{
	return kinds == (FZN_RPC_AUDIO | FZN_RPC_VIDEO) ? QObject::tr("audio and video")
	       : kinds == FZN_RPC_VIDEO                 ? QObject::tr("video")
	                                                : QObject::tr("audio");
}

fzn_call_view::fzn_call_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc), m_seen(new seen)
{
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);

	m_list = new QListWidget(this);
	m_list->setAccessibleName(tr("Calls"));
	m_answer = new QPushButton(tr("Answer"), this);
	m_decline = new QPushButton(tr("Decline"), this);
	m_hang_up = new QPushButton(tr("Hang up"), this);
	m_status = fzn_plain_label(this);
	qtkit_announce_changes(m_status);
	m_status->setWordWrap(true);

	/* NOTHING BUT "No call." WHEN THERE IS NONE, sec 1809: the empty list
	 * and three greyed buttons were a white box with nothing to do in it.
	 * The list and the buttons appear with the first call. */
	m_call_row = new QWidget(this);
	auto *row = new QHBoxLayout(m_call_row);
	row->setContentsMargins(0, 0, 0, 0); /* qtty-allow: the row lines up with the list, as a layout did */
	row->addWidget(m_answer);
	row->addWidget(m_decline);
	row->addWidget(m_hang_up);
	row->addStretch(1);
	auto *col = new QVBoxLayout(this);
	col->addWidget(m_list, 1);
	col->addWidget(m_call_row);
	col->addWidget(m_status);
	/* MORE CHOICES: how long a call rings here (sec 1717), read on opening. */
	m_more = new QCheckBox(tr("More choices"), this);
	m_choices = new QWidget(this);
	{
		auto *box = new QVBoxLayout(m_choices);
		fzn_no_margins(box);
		auto *what = fzn_plain_label(tr("How long a call to you rings on this device before the caller is told "
		                                "there was no answer:"),
		                             m_choices);

		what->setWordWrap(true);
		m_ring = new fzn_combo_box(m_choices);
		m_ring->setAccessibleName(tr("How long a call rings"));
		box->addWidget(what);
		box->addWidget(m_ring);
	}
	m_choices->hide();
	col->addWidget(m_more);
	col->addWidget(m_choices);
	col->addStretch(0); /* takes the room only while the list is hidden */
	m_list->hide();
	m_call_row->hide();
	connect(m_more, &QCheckBox::toggled, [this](bool on) {
		m_choices->setVisible(on);
		if (on)
			read_ring();
	});
	connect(m_ring, QOverload<int>::of(&QComboBox::activated), [this](int i) { (void)choose_ring(i); });

	connect(m_list, &QListWidget::currentRowChanged, [this](int r) { select(r); });
	/* A SCREEN READER CHOOSES TOO, sec 1423: its double tap only selects. */
	qtkit_choose_by_screen_reader(m_list, nullptr);
	connect(m_answer, &QPushButton::clicked, [this]() { answer(); });
	connect(m_decline, &QPushButton::clicked, [this]() { decline(); });
	connect(m_hang_up, &QPushButton::clicked, [this]() { hang_up(); });
	m_status->setText(tr("No call."));
	fzn_keep_answer::said(m_status); /* the view's own words, not an answer (sec 1225) */
	select(-1);
}

/* ---- how long a call rings here, sec 1717 ---------------------------------------- */

/* The times offered, in seconds, beside the default -- as a phone's
 * "ring for" choice offers a handful rather than a number to type. */
static const int ring_times[] = { 15, 30, 45, 60, 90, 120 };

/* SECONDS FROM THE NODE'S WORDS: "45s", "2m", or bare seconds; 0 unread. */
static int ring_seconds(const char *v, size_t n)
{
	const QString t = QString::fromUtf8(v, (int)n).trimmed();
	bool ok = false;
	int s = t.left(t.size() - (t.endsWith(QLatin1Char('s')) || t.endsWith(QLatin1Char('m')) ? 1 : 0)).toInt(&ok);

	return ok ? (t.endsWith(QLatin1Char('m')) ? s * 60 : s) : 0;
}

void fzn_call_view::read_ring()
{
	fzn_rpc_config_get_resp_t got;

	memset(&got, 0, sizeof got);
	m_ring_reading = true;
	m_ring->clear();
	if (fzn_rpc_config_get(&m_rpc->c, "call.ring", 9, &got) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		m_ring_reading = false;
		return;
	}
	/* THE DEFAULT SAID WITH WHAT IT IS NOW: set nowhere, the value read is
	 * the default; set, the default is the registry's 45 s. */
	const int now = ring_seconds(got.value, got.value_len);
	m_ring->addItem(got.set_at ? tr("Default (45 s)") : tr("Default (%1 s)").arg(now ? now : 45), 0);
	for (int t : ring_times)
		m_ring->addItem(tr("%1 s").arg(t), t);
	if (got.set_at && now) {
		if (m_ring->findData(now) < 0)
			m_ring->addItem(tr("%1 s").arg(now), now);
		m_ring->setCurrentIndex(m_ring->findData(now));
	} else {
		m_ring->setCurrentIndex(0);
	}
	m_ring_reading = false;
}

QStringList fzn_call_view::ring_choices() const
{
	QStringList out;

	for (int i = 0; i < m_ring->count(); i++)
		out << m_ring->itemText(i);
	return out;
}

int fzn_call_view::ring_chosen() const { return m_ring->currentIndex(); }

bool fzn_call_view::choose_ring(int choice)
{
	if (m_ring_reading || choice < 0 || choice >= m_ring->count())
		return false;
	const int seconds = m_ring->itemData(choice).toInt();
	const QByteArray v = QByteArray::number(seconds) + 's';
	const int rc = seconds ? fzn_rpc_config_set(&m_rpc->c, "call.ring", 9, v.constData(), (size_t)v.size(), nullptr,
	                                            0, nullptr)
	                       : fzn_rpc_config_clear(&m_rpc->c, "call.ring", 9);

	if (rc != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		read_ring();
		return false;
	}
	read_ring();
	m_status->setText(seconds ? tr("A call to you rings here for %1 s now.").arg(seconds)
	                          : tr("A call to you rings here for the default time now."));
	return true;
}

fzn_call_view::~fzn_call_view()
{
	delete m_seen;
	delete m_rpc;
}

bool fzn_call_view::refresh()
{
	fzn_rpc_entry_t live[FZN_RPC_CALLS_MAX];
	size_t n = 0, i;
	int k;
	seen now;
	fzn_keep_answer answer(m_status);

	if (fzn_rpc_calls(&m_rpc->c, live, FZN_RPC_CALLS_MAX, &n) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		fzn_keep_answer::said(m_status);
		return false;
	}
	/* THE PERSON'S PLACE AND THEIR LAST ANSWER, kept across the refill
	 * (sec 1225). */
	fzn_keep_place place(m_list, 0, ROLE_ID);
	m_list->clear();
	for (i = 0; i < n; i++) {
		const fzn_rpc_entry_t *e = &live[i];
		char name[FZN_RPC_PEER_NAME_MAX + 1];
		QString who = e->has_user && fzn_rpc_user_name(&m_rpc->c, e->user, name, sizeof name)
		                      ? QString::fromUtf8(name)
		                      : tr("someone");
		/* A GROUP'S CALL as the group's, sec 1984. */
		char group[FZN_RPC_PEER_NAME_MAX + 1];
		const bool in_group = e->has_group && fzn_rpc_group_name_of(&m_rpc->c, e->group, group, sizeof group);
		const QString g = in_group ? QString::fromUtf8(group) : QString();
		QString said = in_group ? (e->state == FZN_RPC_RINGING_IN
		                                   ? tr("%1 is calling everyone in %2 (%3)").arg(who, g, kinds_words(e->kinds))
		                           : e->state == FZN_RPC_RINGING_OUT ? tr("Calling everyone in %1...").arg(g)
		                                                             : tr("In a call in %1").arg(g))
		               : e->state == FZN_RPC_RINGING_IN
		                       ? tr("%1 is calling (%2)").arg(who, kinds_words(e->kinds))
		               : e->state == FZN_RPC_RINGING_OUT ? tr("Calling %1...").arg(who)
		                                                 : tr("In a call with %1").arg(who);
		/* AND WHO ELSE A CALL OF SEVERAL RINGS, sec 2054: "bob is calling you
		 * and cleo", "Calling bob, cleo and someone else...". */
		char others[(FZN_RPC_OTHERS_MAX + 1) * (FZN_RPC_PEER_NAME_MAX + 2) + 48];
		const QByteArray first = (e->state == FZN_RPC_RINGING_IN ? tr("you") : who).toUtf8();
		if (!in_group && e->others_total
		    && fzn_rpc_call_others_words(&m_rpc->c, e, first.constData(), others, sizeof others) > 0) {
			const QString all = QString::fromUtf8(others);

			said = e->state == FZN_RPC_RINGING_IN    ? tr("%1 is calling %2 (%3)").arg(who, all, kinds_words(e->kinds))
			       : e->state == FZN_RPC_RINGING_OUT ? tr("Calling %1...").arg(all)
			                                         : tr("In a call rung to %1").arg(all);
		}
		/* A RING NOT YET GOT THERE SAID SO, sec 1997. */
		if (e->state == FZN_RPC_RINGING_OUT && !e->reached)
			said = in_group ? tr("Calling everyone in %1: nobody reached yet...").arg(g)
			                : tr("Calling %1: not reached yet...").arg(who);
		if (in_group)
			who = tr("%1 in %2").arg(who, g);
		auto *item = new QListWidgetItem(said, m_list);
		item->setData(ROLE_ID, QByteArray(e->id, FZN_RPC_ID_HEX));
		item->setData(ROLE_STATE, (int)e->state);
		now.ids.append(QByteArray(e->id, FZN_RPC_ID_HEX));
		now.who.append(who);
		now.state.append(e->state);
	}
	/* A CALL GONE FROM THE LIST HAS ENDED: said with why, sec 1082, and a
	 * missed one as missed, sec 1090. */
	QString ended;
	for (k = 0; k < m_seen->ids.size(); k++) {
		if (now.ids.contains(m_seen->ids.at(k)))
			continue;
		char reason[FZN_RPC_REASON_MAX + 1] = "";
		if (fzn_rpc_ended(&m_rpc->c, m_seen->ids.at(k).constData(), reason, sizeof reason) != FZN_RPC_OK
		    || !reason[0])
			continue; /* forgotten past its 30 s, or live again */
		ended = m_seen->state.at(k) == FZN_RPC_RINGING_IN && fzn_rpc_missed(reason)
		                ? tr("Missed call from %1.").arg(m_seen->who.at(k))
		                : tr("The call with %1 ended: %2.")
		                          .arg(m_seen->who.at(k), QString::fromUtf8(fzn_rpc_ended_words(reason)));
	}
	*m_seen = now;
	m_list->setVisible(n > 0);
	m_call_row->setVisible(n > 0);
	m_status->setText(!ended.isEmpty() ? ended : n ? QString() : tr("No call."));
	/* The call chosen, else the first; a call that ended is said over
	 * any older answer. */
	const int chosen = place.restore();
	select(chosen >= 0 ? chosen : n ? 0 : -1);
	if (ended.isEmpty())
		answer.restore();
	else
		fzn_keep_answer::said(m_status);
	return true;
}

bool fzn_call_view::call(const QString &contact, bool video)
{
	/* ONE CONTACT OR GROUP, a comma in its name escaped (sec 2037). */
	QByteArray who = fzn_gui_one_callee(contact.toUtf8());
	char id[FZN_RPC_ID_HEX + 1];
	if (fzn_rpc_ring(&m_rpc->c, who.constData(), (size_t)who.size(),
	                 video ? (uint8_t)(FZN_RPC_AUDIO | FZN_RPC_VIDEO) : (uint8_t)FZN_RPC_AUDIO, id)
	    != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	refresh();
	return true;
}

void fzn_call_view::select(int row)
{
	QListWidgetItem *item = row >= 0 ? m_list->item(row) : nullptr;
	if (item && m_list->currentRow() != row)
		m_list->setCurrentRow(row);
	/* NOTHING CHOSEN CLEARS THE ROW TOO: an act reads the current row, and a
	 * refresh no longer clears it (sec 1225). */
	if (!item && m_list->currentRow() >= 0)
		m_list->setCurrentRow(-1);
	const int state = item ? item->data(ROLE_STATE).toInt() : 0;
	/* WHAT EACH STATE ALLOWS: a call ringing here is answered or declined;
	 * one ringing out or up is hung up. */
	m_answer->setEnabled(state == FZN_RPC_RINGING_IN);
	m_decline->setEnabled(state == FZN_RPC_RINGING_IN);
	m_hang_up->setEnabled(state == FZN_RPC_RINGING_OUT || state == FZN_RPC_UP);
}

bool fzn_call_view::respond(const char *what, int state)
{
	QListWidgetItem *item = m_list->currentItem();
	if (!item || item->data(ROLE_STATE).toInt() != state)
		return false;
	QByteArray id = item->data(ROLE_ID).toByteArray();
	if (fzn_rpc_respond(&m_rpc->c, id.constData(), what) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	/* ANSWERED, EVERY OTHER CALL UP OR RINGING OUT ENDS, as in the call bar
	 * (sec 1997): left up, the one answered heard nobody. */
	if (!strcmp(what, "answer"))
		for (int i = 0; i < m_list->count(); i++) {
			QListWidgetItem *other = m_list->item(i);
			const int s = other->data(ROLE_STATE).toInt();
			const QByteArray o = other->data(ROLE_ID).toByteArray();

			if (other != item && (s == FZN_RPC_UP || s == FZN_RPC_RINGING_OUT))
				(void)fzn_rpc_respond(&m_rpc->c, o.constData(), "hangup");
		}
	refresh();
	return true;
}

bool fzn_call_view::answer() { return respond("answer", FZN_RPC_RINGING_IN); }

bool fzn_call_view::decline() { return respond("decline", FZN_RPC_RINGING_IN); }

bool fzn_call_view::hang_up()
{
	QListWidgetItem *item = m_list->currentItem();
	const int state = item ? item->data(ROLE_STATE).toInt() : 0;
	return respond("hangup", state == FZN_RPC_UP ? FZN_RPC_UP : FZN_RPC_RINGING_OUT);
}

QStringList fzn_call_view::calls() const
{
	QStringList out;
	for (int i = 0; i < m_list->count(); i++)
		out << m_list->item(i)->text();
	return out;
}

QString fzn_call_view::status() const { return m_status->text(); }
