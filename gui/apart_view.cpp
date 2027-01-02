/* See apart_view.h. */
#include "apart_view.h"
#include "answer_near.h"
#include "combo.h"
#include "keep_place.h"
#include "phone_layout.h"
#include "plain_label.h"
#include "rpc_ask.h"
#include "tab_as_read.h"
#include "words_button.h"

#include <QCoreApplication>
#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QSignalBlocker>
#include <QTimer>
#include <QVBoxLayout>

#include <string.h>

#define TICK_MS 300

/* WHAT IS UNDER WAY, and the client that speaks to the machine through this device's own. */
struct fzn_gui_apart {
	struct machine {
		QString key, name;
		bool own; /* one of this person's devices; else one they log in at */
	};
	QList<machine> all;
	fzn_rpc_t there, other;
	fzn_rpc_at_t at, other_at;
	fzn_rpc_apart_move_t move;
	QString name; /* of the one under way */
	bool on = false, ending = false;
	fzn_rpc_apart_t kept; /* how the one chosen stands, where it was asked */
	QString was;
	QString looked; /* the one `kept` and `move` are of */

	/* WHERE THE ONE CHOSEN IS in `all`, by its key; -1 for none. */
	int at_of(const QComboBox *chooser) const
	{
		const QString key = chooser->currentIndex() < 0 ? QString() : chooser->currentData().toString();

		for (int i = 0; !key.isEmpty() && i < all.size(); i++)
			if (all[i].key == key)
				return i;
		return -1;
	}
};

/* WHAT A MACHINE SAYS IS LACKING, in this person's language: its words are the node's. */
static QString kind_words(const char *what)
{
	static const struct {
		const char *node, *shown;
	} KINDS[] = {
		{ "files", QT_TRANSLATE_NOOP("fzn_apart_view", "files") },
		{ "files' keys", QT_TRANSLATE_NOOP("fzn_apart_view", "files' keys") },
		{ "files shared", QT_TRANSLATE_NOOP("fzn_apart_view", "files shared") },
		{ "notes", QT_TRANSLATE_NOOP("fzn_apart_view", "notes") },
		{ "notes' keys", QT_TRANSLATE_NOOP("fzn_apart_view", "notes' keys") },
		{ "notes shared", QT_TRANSLATE_NOOP("fzn_apart_view", "notes shared") },
		{ "notes shared with you", QT_TRANSLATE_NOOP("fzn_apart_view", "notes shared with you") },
		{ "notes' earlier versions", QT_TRANSLATE_NOOP("fzn_apart_view", "notes' earlier versions") },
		{ "messages", QT_TRANSLATE_NOOP("fzn_apart_view", "messages") },
		{ "messages' keys", QT_TRANSLATE_NOOP("fzn_apart_view", "messages' keys") },
		{ "contacts", QT_TRANSLATE_NOOP("fzn_apart_view", "contacts") },
		{ "groups", QT_TRANSLATE_NOOP("fzn_apart_view", "groups") },
		{ "settings", QT_TRANSLATE_NOOP("fzn_apart_view", "settings") },
	};
	for (const auto &k : KINDS)
		if (!strcmp(k.node, what))
			return QCoreApplication::translate("fzn_apart_view", k.shown);
	return QString::fromUtf8(what);
}

static QString error_of(const fzn_rpc_t &c, const fzn_gui_rpc *here)
{
	return c.error[0] ? QString::fromUtf8(c.error) : QString::fromUtf8(fzn_gui_rpc_silent(here));
}

fzn_apart_view::fzn_apart_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc), m_on(new fzn_gui_apart)
{
	fzn_phone_layout_watch(this);
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	memset(&m_on->move, 0, sizeof m_on->move);
	memset(&m_on->kept, 0, sizeof m_on->kept);
	auto *title = fzn_plain_label(tr("A machine on its own"), this);
	QFont bold = title->font();
	bold.setBold(true);
	title->setFont(bold);
	auto *note = fzn_plain_label(tr("A server among your own devices holds your notes and messages like the rest. Moved out, it "
	                                "holds none of them, and you manage it from here as yourself."),
	                             this);
	note->setWordWrap(true);
	m_none = fzn_plain_label(tr("You have no other device."), this);
	m_none->setWordWrap(true);
	m_machine = new fzn_combo_box(this);
	m_machine->setAccessibleName(tr("Which machine"));
	m_beside = new fzn_combo_box(this);
	m_beside->setAccessibleName(tr("Where it goes"));
	m_machine->setPlaceholderText(tr("Choose a machine"));
	m_beside->setPlaceholderText(tr("Choose where it goes"));
	m_next = new fzn_words_button(QString(), this);
	m_back = new QPushButton(tr("Take it back"), this);
	m_end = new QPushButton(tr("Let go of what it kept..."), this);
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);
	m_timer = new QTimer(this);
	m_timer->setInterval(TICK_MS);

	auto *acts = new QHBoxLayout;
	acts->addWidget(m_next);
	acts->addWidget(m_back);
	acts->addWidget(m_end);
	acts->addStretch(1);
	auto *col = new QVBoxLayout(this);
	col->setContentsMargins(0, 0, 0, 0); /* qtty-allow: none at all, in pixels or cells */
	col->addWidget(title);
	col->addWidget(note);
	col->addWidget(m_none);
	col->addWidget(m_machine);
	col->addWidget(m_beside);
	col->addLayout(acts);
	col->addWidget(m_status);
	col->addStretch(1);

	connect(m_machine, &QComboBox::currentIndexChanged, [this]() { look(); });
	connect(m_next, &QPushButton::clicked, [this]() { next(); });
	connect(m_back, &QPushButton::clicked, [this]() { take_back(); });
	connect(m_end, &QPushButton::clicked, [this]() { let_go(); });
	connect(m_timer, &QTimer::timeout, [this]() { tick(); });
	fzn_answer_near(this, m_status);
	shown();
	fzn_tab_as_read(this);
}

fzn_apart_view::~fzn_apart_view()
{
	delete m_on;
	delete m_rpc;
}

bool fzn_apart_view::busy() const { return m_on->on; }

bool fzn_apart_view::refresh()
{
	fzn_gui_siblings siblings;
	std::vector<fzn_rpc_visited_t> visited;
	QString gone, place_gone;
	const bool ready = m_on->move.at == FZN_RPC_APART_READY;

	if (m_on->on)
		return true;
	if (fzn_gui_sibling_list(&m_rpc->c, &siblings) != FZN_RPC_OK) {
		m_status->setText(error_of(m_rpc->c, m_rpc));
		return m_rpc->c.answered;
	}
	m_on->all.clear();
	for (size_t i = 0; i < siblings.count; i++) {
		const auto &e = siblings.entries[i];
		const QString key = QString::fromLatin1(QByteArray((const char *)e.host_pubkey, 32).toHex());

		m_on->all.append({ key, e.name_len ? QString::fromUtf8(e.name, (int)e.name_len) : key.left(8), true });
	}
	(void)fzn_gui_every(visited, [this](fzn_rpc_visited_t *rows, size_t room, size_t *n) {
		return fzn_rpc_visited(&m_rpc->c, rows, room, n);
	});
	for (const fzn_rpc_visited_t &v : visited)
		m_on->all.append({ QString::fromLatin1(v.host),
		                   v.name[0] ? QString::fromUtf8(v.name) : QString::fromUtf8(v.where), false });
	{
		const QSignalBlocker one(m_machine), two(m_beside);
		QList<qtkit_combo_item> machines, places;

		places.append({ tr("to a place of its own") });
		for (const auto &m : std::as_const(m_on->all)) {
			machines.append({ m.own ? m.name : tr("%1, where you log in").arg(m.name), m.key });
			if (!m.own)
				places.append({ tr("beside %1").arg(m.name), m.key });
		}
		/* Not answered, both stand, and at_of() finds none it cannot name. */
		if (m_rpc->c.answered) {
			fzn_fill_choice(m_machine, machines, &gone);
			fzn_fill_choice(m_beside, places, &place_gone);
		}
	}
	look();
	/* GONE, AND SAID, sec 2199: what this view does to a machine, and where it
	 * puts it, is never done to the next in the list. */
	if (!gone.isEmpty())
		m_status->setText(tr("\"%1\" is no longer among your devices and the machines you log in at, so none is chosen.").arg(gone));
	else if (ready && !place_gone.isEmpty())
		m_status->setText(tr("The place chosen, \"%1\", is no longer there. Choose where it goes.").arg(place_gone));
	return true;
}

/* HOW THE ONE CHOSEN STANDS: asked of a machine they log in at, as it may hold what it kept. */
void fzn_apart_view::look()
{
	const int i = m_on->at_of(m_machine);
	const QString key = i < 0 ? QString() : m_on->all[i].key;

	if (m_on->on)
		return;
	memset(&m_on->kept, 0, sizeof m_on->kept);
	/* WHAT WAS FOUND OF THE SAME MACHINE STANDS, sec 2199: a host that reads the
	 * page again took "Move it out now" away as it was read. */
	if (key != m_on->looked || (i >= 0 && !m_on->all[i].own))
		memset(&m_on->move, 0, sizeof m_on->move);
	m_on->looked = key;
	if (i >= 0 && !m_on->all[i].own && isVisible()
	    && fzn_rpc_init_at(&m_on->there, &m_on->at, &m_rpc->c, m_on->all[i].key.toLatin1().constData()) == FZN_RPC_OK
	    && fzn_rpc_apart(&m_on->there, &m_on->kept) != FZN_RPC_OK)
		memset(&m_on->kept, 0, sizeof m_on->kept);
	shown();
}

/* THE BUTTONS THAT MEAN SOMETHING NOW. */
void fzn_apart_view::shown()
{
	const int i = m_on->at_of(m_machine);
	const bool any = i >= 0, own = any && m_on->all[i].own;
	const bool ready = m_on->move.at == FZN_RPC_APART_READY;

	m_none->setVisible(m_on->all.isEmpty());
	m_machine->setVisible(!m_on->all.isEmpty());
	m_machine->setEnabled(!m_on->on);
	m_beside->setVisible(own && m_beside->count() > 1);
	m_beside->setEnabled(!m_on->on || ready);
	m_next->setVisible(own);
	m_next->setEnabled(!m_on->on || ready);
	m_next->setText(ready ? tr("Move it out now") : tr("See whether it can move out"));
	m_back->setVisible(!own && m_on->kept.state == FZN_RPC_APART_IS && !m_on->on);
	m_end->setVisible(!own && m_on->kept.state == FZN_RPC_APART_IS && !m_on->on);
}

void fzn_apart_view::choose(int machine) { m_machine->setCurrentIndex(machine); }

void fzn_apart_view::set_beside(int place) { m_beside->setCurrentIndex(place); }

bool fzn_apart_view::next()
{
	const int i = m_on->at_of(m_machine);

	if (i < 0 || !m_on->all[i].own)
		return false;
	const QString name = m_on->all[i].name;
	if (m_on->move.at != FZN_RPC_APART_READY) {
		if (m_on->on
		    || fzn_rpc_init_at(&m_on->there, &m_on->at, &m_rpc->c, m_on->all[i].key.toLatin1().constData()) != FZN_RPC_OK)
			return false;
		memset(&m_on->move, 0, sizeof m_on->move);
		snprintf(m_on->move.name, sizeof m_on->move.name, "%s", name.toUtf8().constData());
		m_on->name = name;
		m_on->on = true;
		m_timer->start();
		m_status->setText(tr("Looking whether this device has everything of yours that is on %1...").arg(name));
		shown();
		tick();
		return true;
	}
	/* MOVED OUT, by a code of the one it is to stand beside. */
	if (m_beside->currentIndex() < 0) {
		m_status->setText(tr("Choose where it goes."));
		return false;
	}
	char code[512] = "";
	const QString beside = m_beside->currentData().toString();

	if (!beside.isEmpty()
	    && (fzn_rpc_init_at(&m_on->other, &m_on->other_at, &m_rpc->c, beside.toLatin1().constData()) != FZN_RPC_OK
	        || fzn_rpc_device_invite(&m_on->other, code, sizeof code) != FZN_RPC_OK)) {
		m_status->setText(tr("Not moved: %1").arg(error_of(m_on->other, m_rpc)));
		return false;
	}
	const int rc = fzn_rpc_apart_go(&m_on->there, &m_on->move, beside.isEmpty() ? nullptr : code);
	memset(code, 0, sizeof code);
	if (rc != FZN_RPC_OK) {
		m_status->setText(tr("Not moved: %1").arg(error_of(m_on->there, m_rpc)));
		m_on->on = false;
		m_timer->stop();
		memset(&m_on->move, 0, sizeof m_on->move);
		shown();
		return false;
	}
	m_on->on = true;
	m_timer->start();
	m_status->setText(tr("%1 is on its way. This device logs in to it as soon as it is there.").arg(m_on->name));
	shown();
	return true;
}

void fzn_apart_view::tick()
{
	fzn_rpc_apart_move_t &m = m_on->move;
	const int before = m.at;

	if (!m_on->on)
		return;
	if (m_on->ending) {
		fzn_rpc_apart_t a;

		/* ONE ANSWER LOST is not the end of it: it goes on there by itself. */
		if (fzn_rpc_apart(&m_on->there, &a) != FZN_RPC_OK)
			return;
		if (a.state == FZN_RPC_APART_ENDING) {
			m_status->setText(tr("What %1 kept of yours is going: %2 so far.").arg(m_on->name).arg(a.asked));
			return;
		}
		m_on->ending = m_on->on = false;
		m_timer->stop();
		if (fzn_rpc_apart_forget(&m_rpc->c, m_on->was.toLatin1().constData()) != FZN_RPC_OK)
			m_status->setText(tr("What %1 kept of yours is gone. The key it had is still among your devices: %2")
			                          .arg(m_on->name, error_of(m_rpc->c, m_rpc)));
		else
			m_status->setText(tr("What %1 kept of yours is gone, and the key it had is out of your devices.").arg(m_on->name));
		const QString done = m_status->text();
		(void)refresh();
		m_status->setText(done);
		return;
	}
	(void)fzn_rpc_apart_tend(&m_rpc->c, m.at < FZN_RPC_APART_GOING ? &m_on->there : nullptr, &m);
	if (m.at == FZN_RPC_APART_CHECKING && m.told.state == FZN_RPC_APART_LACKING) {
		QStringList kinds;

		for (size_t i = 0; i < m.told.kind_count; i++)
			kinds << tr("%1 (%2)").arg(kind_words(m.told.kinds[i].what)).arg((qulonglong)m.told.kinds[i].count);
		m_status->setText(tr("Still only on %1: %2. They are being brought here; it looks again in a moment.")
		                          .arg(m_on->name, kinds.join(QStringLiteral(", "))));
	} else if (m.at == FZN_RPC_APART_READY && before != m.at) {
		/* WAITS FOR THE PERSON, with nothing more to ask. */
		m_timer->stop();
		m_on->on = false;
		m_status->setText(tr("This device has everything of yours that is on %1. Moved out, it keeps a copy until you say otherwise, "
		                     "so it can be taken back.")
		                          .arg(m_on->name));
		shown();
	} else if (m.at == FZN_RPC_APART_STOPPED || m.at == FZN_RPC_APART_IN) {
		const bool in = m.at == FZN_RPC_APART_IN;
		const QString why = QString::fromUtf8(m.error), key = QString::fromLatin1(m.key);

		m_timer->stop();
		m_on->on = false;
		memset(&m, 0, sizeof m);
		(void)refresh();
		if (in && m_machine->findData(key) >= 0)
			m_machine->setCurrentIndex(m_machine->findData(key));
		m_status->setText(in ? tr("%1 is on its own now, and you are logged in there. When all is as you want it, have it let go of what "
		                          "it kept.")
		                               .arg(m_on->name)
		                     : tr("Not moved: %1").arg(why));
	}
}

bool fzn_apart_view::take_back()
{
	const int i = m_on->at_of(m_machine);

	if (m_on->on || i < 0 || !has_left())
		return false;
	const QByteArray key = m_on->all[i].key.toLatin1();
	const QString name = m_on->all[i].name;
	if (fzn_rpc_apart_back(&m_on->there) != FZN_RPC_OK) {
		m_status->setText(error_of(m_on->there, m_rpc));
		return false;
	}
	/* THE HOST THAT IS NO MORE, a contact and a login to nothing. */
	(void)fzn_rpc_visit_leave(&m_rpc->c, key.constData());
	(void)fzn_rpc_visited_forget(&m_rpc->c, key.constData());
	(void)fzn_rpc_peer_remove(&m_rpc->c, key.constData(), 64);
	(void)refresh();
	m_status->setText(tr("%1 is on its way back among your devices, as it was.").arg(name));
	return true;
}

bool fzn_apart_view::let_go()
{
	const int i = m_on->at_of(m_machine);

	if (m_on->on || i < 0 || !has_left())
		return false;
	m_on->name = m_on->all[i].name;
	if (!m_again.confirmed(m_on->all[i].key)) {
		m_status->setText(tr("Press again and what %1 kept of your notes, messages and files is gone from it for good. It cannot be "
		                     "taken back after that.")
		                          .arg(m_on->name));
		return false;
	}
	m_on->was = QString::fromLatin1(m_on->kept.was);
	if (fzn_rpc_apart_end(&m_on->there) != FZN_RPC_OK) {
		m_status->setText(error_of(m_on->there, m_rpc));
		return false;
	}
	m_on->on = m_on->ending = true;
	m_timer->start();
	m_status->setText(tr("What %1 kept of yours is going.").arg(m_on->name));
	shown();
	return true;
}

QStringList fzn_apart_view::machines() const
{
	QStringList out;

	for (int i = 0; i < m_machine->count(); i++)
		out << m_machine->itemText(i);
	return out;
}

QStringList fzn_apart_view::places() const
{
	QStringList out;

	for (int i = 0; i < m_beside->count(); i++)
		out << m_beside->itemText(i);
	return out;
}

QString fzn_apart_view::next_text() const { return m_next->isHidden() ? QString() : m_next->text(); }

bool fzn_apart_view::has_left() const { return m_on->kept.state == FZN_RPC_APART_IS; }

QString fzn_apart_view::status() const { return m_status->text(); }
