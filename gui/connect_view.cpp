/* See connect_view.h. */

#include "connect_view.h"
#include "tab_as_read.h"
#include "words_button.h"
#include "type_here.h"
#include <qtkit/qtkit_announce.h>
#include <qtkit/qtkit_flow_layout.h>
#include <qtkit/qtkit_wrapping_check.h>
#include "compact.h"
#include "combo.h"
#include "phone_layout.h"
#include "plain_label.h"
#include "qr_view.h"
#include "rpc_ask.h"

extern "C" {
#include "../hex/hex.h"
}

#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSignalBlocker>
#include <QTimer>
#include <QVBoxLayout>

#include <string.h>

#include <algorithm>
#include <utility>

/* THE ROW THAT IS NO MACHINE YET, and as many turns of the timer as the node
 * takes to give up, and then some. */
static const char ANOTHER[] = "another";
/* And one logged in at before, its key after this. */
static const char AGAIN[] = "again:";
#define LOOK_EVERY_MS 250
#define LOOKS_MAX 60
/* What the node keeps of a name, in bytes. */
#define NAME_BYTES 64

/* THIS MACHINE'S NODE, and the one chosen through it. */
struct fzn_connect_target {
	fzn_notebook_view_ask_t ask;
	void *ask_ctx;
	fzn_gui_rpc here, there;
	fzn_rpc_at_t at;
	bool remote;
	/* LOGGED IN at the one chosen, and what to do when a line of a page's finds
	 * that is over. */
	bool visiting = false;
	std::function<void()> over;
};

/* Said by the node of a visit that ended there, and by one started again here. */
static bool says_over(const char *reply, size_t len)
{
	const QByteArray said = QByteArray::fromRawData(reply, (int)len);

	return said.startsWith("error that visit is over")
	       || said.startsWith("error that host is not one this node reaches");
}

/* `login:alice` is shown, and typed, as alice: the estate's own kind. */
static QString shown_name(const char *principal)
{
	const QString p = QString::fromUtf8(principal);

	/* BY A KEY of one's own, whose digits say nothing to whoever holds it. */
	if (p.startsWith(QStringLiteral("fuzznet:")))
		return QObject::tr("yourself");
	return p.startsWith(QStringLiteral("login:")) ? p.mid(6) : p;
}

fzn_connect_view::fzn_connect_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_target(new fzn_connect_target)
{
	fzn_phone_layout_watch(this);
	m_target->ask = ask;
	m_target->ask_ctx = ask_ctx;
	m_target->remote = false;
	/* NOT WITHIN THE PAGE'S ASKING, which is under way. */
	m_target->over = [this]() { QTimer::singleShot(0, this, [this]() { offer_again(); }); };
	fzn_gui_rpc_init(&m_target->here, ask, ask_ctx);
	m_machines = new fzn_combo_box(this);
	m_machines->setAccessibleName(tr("The machine this window configures"));
	m_status = fzn_plain_label(this);
	qtkit_announce_changes(m_status);
	m_status->setWordWrap(true);
	m_let = new fzn_words_button(tr("Let my other devices configure it"), this);
	m_let->hide();
	m_leave = new QPushButton(tr("Leave it"), this);
	m_leave->setToolTip(fzn_plain_tip(tr("Log out of that machine. Its settings stay as they are.")));
	m_leave->hide();

	/* WHAT THE OTHER MACHINE'S OWNER GAVE. */
	m_form = new QWidget(this);
	m_intro = fzn_plain_label(m_form);
	m_intro->setWordWrap(true);
	m_code_label = fzn_plain_label(tr("Its code"), m_form);
	m_code = new QLineEdit(m_form);
	/* A PHONE'S KEYBOARD capitalises otherwise, and another spelling is refused as a
	 * wrong password is (fuzzypickles, 2026-12-16). */
	m_code->setInputMethodHints(Qt::ImhNoAutoUppercase | Qt::ImhNoPredictiveText);
	m_code->setPlaceholderText(QStringLiteral("FZL1:..."));
	m_code->setAccessibleName(tr("The machine's code"));
	m_code_label->setBuddy(m_code);
	m_myself = new qtkit_wrapping_check(tr("As myself, with no password"), m_form);
	m_myself->setToolTip(fzn_plain_tip(tr("Where whoever looks after it has you among their contacts and let you in.")));
	auto *who_label = fzn_plain_label(tr("Your name there"), m_form);
	m_who = new QLineEdit(m_form);
	m_who->setInputMethodHints(Qt::ImhNoAutoUppercase | Qt::ImhNoPredictiveText);
	m_who->setAccessibleName(tr("Your name there"));
	who_label->setBuddy(m_who);
	auto *password_label = fzn_plain_label(tr("Password"), m_form);
	m_password = new QLineEdit(m_form);
	m_password->setEchoMode(QLineEdit::Password);
	m_password->setAccessibleName(tr("Password"));
	password_label->setBuddy(m_password);
	auto *name_label = fzn_plain_label(tr("What you call it (optional)"), m_form);
	m_name = new QLineEdit(m_form);
	m_name->setMaxLength(NAME_BYTES);
	m_name->setPlaceholderText(tr("The office router"));
	m_name->setAccessibleName(tr("What you call it"));
	name_label->setBuddy(m_name);
	m_enter = new QPushButton(tr("Log in"), m_form);
	m_not = new QPushButton(tr("Cancel"), m_form);
	auto *acts = new qtkit_flow_layout(nullptr, 0, -1, -1);
	acts->addWidget(m_enter);
	acts->addWidget(m_not);
	m_forget = new QPushButton(tr("Forget it"), m_form);
	m_forget->setToolTip(fzn_plain_tip(tr("Take that machine out of this list. Its code is needed to log in there again.")));
	m_forget->hide();
	acts->addWidget(m_forget);
	auto *form = new QVBoxLayout(m_form);
	form->setContentsMargins(0, 0, 0, 0); /* qtty-allow: none at all, in pixels or cells */
	for (QWidget *w : std::initializer_list<QWidget *>{ m_intro, m_code_label, m_code, m_myself, who_label, m_who,
	                                                    password_label, m_password, name_label, m_name })
		form->addWidget(w);
	form->addLayout(acts);
	/* WHAT CAME OF IT UNDER THE BUTTON, sec 1731. */
	m_answer = fzn_plain_label(m_form);
	m_answer->setWordWrap(true);
	form->addWidget(m_answer);
	m_form->hide();
	m_waits = new QTimer(this);
	m_waits->setInterval(LOOK_EVERY_MS);
	auto *row = new QHBoxLayout;
	row->addWidget(m_machines);
	row->addWidget(m_status, 1);
	auto *col = new QVBoxLayout(this);
	col->addLayout(row);
	col->addWidget(m_let);
	col->addWidget(m_leave, 0, Qt::AlignLeft);
	m_beside = new fzn_words_button(tr("Add a machine beside it..."), this);
	m_beside->setToolTip(fzn_plain_tip(tr("One more like it, looked after together: whoever may do something here may there too.")));
	m_beside->hide();
	col->addWidget(m_beside, 0, Qt::AlignLeft);
	m_beside_box = new QWidget(this);
	{
		auto *box = new QVBoxLayout(m_beside_box);

		fzn_no_margins(box);
		m_beside_note = fzn_plain_label(m_beside_box);
		m_beside_note->setWordWrap(true);
		m_beside_code = new QLineEdit(m_beside_box);
		m_beside_code->setReadOnly(true);
		m_beside_code->setAccessibleName(tr("The code the new machine joins by"));
		m_beside_qr = new fzn_qr_view(m_beside_box);
		m_beside_qr->setAccessibleName(tr("The same code to scan"));
		box->addWidget(m_beside_note);
		box->addWidget(m_beside_code);
		box->addWidget(m_beside_qr);
	}
	m_beside_box->hide();
	col->addWidget(m_beside_box);
	connect(m_beside, &QPushButton::clicked, [this]() { add_beside(); });
	col->addWidget(m_form);
	col->addStretch(1);
	connect(m_machines, qOverload<int>(&QComboBox::activated), [this](int i) {
		const QString peer = m_machines->itemData(i).toString();

		if (peer == QLatin1String(ANOTHER))
			show_form(true);
		else if (peer.startsWith(QLatin1String(AGAIN)))
			again(peer.mid((int)sizeof AGAIN - 1));
		else
			choose(peer);
	});
	connect(m_enter, &QPushButton::clicked, [this]() {
		const bool myself = m_myself->isChecked();

		if (!myself && m_who->text().trimmed().isEmpty()) {
			m_answer->setText(tr("The code, the name and the password are all needed."));
			return;
		}
		log_in(m_again.isEmpty() ? m_code->text() : m_again, myself ? QString() : m_who->text(), myself ? QString() : m_password->text());
	});
	connect(m_myself, &QCheckBox::toggled, [this, who_label, password_label](bool myself) {
		for (QWidget *w : std::initializer_list<QWidget *>{ who_label, m_who, password_label, m_password })
			w->setVisible(!myself);
	});
	connect(m_password, &QLineEdit::returnPressed, m_enter, &QPushButton::click);
	connect(m_not, &QPushButton::clicked, [this]() { show_form(false); });
	connect(m_leave, &QPushButton::clicked, [this]() { leave(); });
	connect(m_forget, &QPushButton::clicked, [this]() { forget(); });
	connect(m_waits, &QTimer::timeout, [this]() { look_in(); });
	connect(m_let, &QPushButton::clicked, [this]() { let_it(); });
	refresh();
	fzn_tab_as_read(this);
}

fzn_connect_view::~fzn_connect_view() { delete m_target; }

void *fzn_connect_view::ask_ctx() const { return m_target; }

size_t fzn_connect_view::ask(void *ctx, const char *line, char *reply, size_t reply_cap)
{
	auto *t = static_cast<fzn_connect_target *>(ctx);
	const char *space = strchr(line, ' ');
	size_t len = 0;

	if (!t->remote)
		return t->ask(t->ask_ctx, line, reply, reply_cap);
	const QByteArray verb(line, space ? (int)(space - line) : (int)strlen(line));
	QByteArray arg(space ? space + 1 : "");
	while (arg.endsWith('\n'))
		arg.chop(1);
	if (reply_cap < 2
	    || t->there.c.answer(t->there.c.answer_ctx, verb.constData(), arg.constData(), (size_t)arg.size(),
	                         (uint8_t *)reply, reply_cap - 1, &len) != FZN_RPC_OK)
		return 0;
	if (t->visiting && says_over(reply, len)) {
		t->visiting = false; /* said once */
		t->over();
	}
	reply[len++] = '\n';
	return len;
}

void fzn_connect_view::refresh()
{
	const QString was = chosen();
	fzn_gui_siblings all;
	{
		const QSignalBlocker quiet(m_machines);

		m_machines->clear();
		m_machines->addItem(tr("This machine"), QString());
		if (fzn_gui_sibling_list(&m_target->here.c, &all) == FZN_RPC_OK)
			for (const fzn_rpc_sibling_entry_t &e : all.entries) {
				char hex[65];

				fzn_hex_encode(e.host_pubkey, 32, hex);
				const QString key = QString::fromLatin1(hex), name = QString::fromUtf8(e.name, (int)e.name_len);
				/* ONE WITH NO NAME is listed by its key's first digits. */
				m_machines->addItem(name.isEmpty() || key.startsWith(name) ? tr("a device %1").arg(key.left(8)) : name,
				                    key);
			}
		/* AND EACH LOGGED IN AT, sec 1835, by where it is: its owner's name for
		 * it is not this user's to know. A node before visits lists none. */
		{
			std::vector<fzn_rpc_visit_t> visits;

			(void)fzn_gui_every(visits, [this](fzn_rpc_visit_t *rows, size_t room, size_t *n) {
				return fzn_rpc_visits(&m_target->here.c, rows, room, n);
			});
			m_visited.clear();
			list_before();
			for (size_t i = 0; i < visits.size(); i++) {
				if (visits[i].state != FZN_RPC_VISIT_IN)
					continue;
				m_visited.append(QString::fromLatin1(visits[i].host));
				m_machines->addItem(tr("%1, as %2").arg(called(m_visited.last(), QString::fromUtf8(visits[i].where)),
				                                        shown_name(visits[i].principal)),
				                    m_visited.last());
			}
			/* AND WHERE THEY WERE BEFORE and are not now. */
			for (const before &b : std::as_const(m_before))
				if (!m_visited.contains(b.host))
					m_machines->addItem(tr("%1, log in again...").arg(b.name.isEmpty() ? b.where : b.name),
					                    QLatin1String(AGAIN) + b.host);
		}
		m_machines->addItem(tr("Another machine..."), QString::fromLatin1(ANOTHER));
		/* ONE NO LONGER LISTED is still the one chosen, and named. */
		if (!was.isEmpty() && m_machines->findData(was) < 0)
			m_machines->addItem(called(was, tr("a device %1").arg(was.left(8))), was);
		m_machines->setCurrentIndex(qMax(0, m_machines->findData(was)));
	}
	look();
}

bool fzn_connect_view::choose(const QString &peer)
{
	const bool moved = peer != chosen();

	m_form->hide();
	if (peer.isEmpty())
		m_target->remote = false;
	else if (fzn_rpc_init_at(&m_target->there.c, &m_target->at, &m_target->here.c, peer.toLatin1().constData())
	         == FZN_RPC_OK)
		m_target->remote = true;
	else
		return false;
	{
		const QSignalBlocker quiet(m_machines);

		m_machines->setCurrentIndex(qMax(0, m_machines->findData(peer)));
	}
	look();
	if (moved && m_changed)
		m_changed();
	return m_answering;
}

QString fzn_connect_view::chosen() const
{
	return m_target->remote ? QString::fromLatin1(m_target->at.host) : QString();
}

/* ASKED WHO IT IS, which any node answers its user: the answer, silence and a
 * refusal each said as itself. */
void fzn_connect_view::look()
{
	fzn_rpc_t *c = m_target->remote ? &m_target->there.c : &m_target->here.c;
	const char *rest = nullptr;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "get", "identity", 8, &rest, &rest_len);
	const QString name = m_machines->currentText();

	m_answering = rc == FZN_RPC_OK;
	m_visiting = false;
	m_beside->hide();
	/* ITS CODE IS OF THE MACHINE CHOSEN THEN. */
	if (m_beside_code->property("of").toString() != chosen()) {
		m_beside_box->hide();
		m_beside_code->clear();
	}
	m_status->setVisible(m_form->isHidden());
	/* A MACHINE LOGGED IN AT answers everybody in who they are there, where it
	 * answers for its identity only who may do everything. */
	if (m_visited.contains(chosen())) {
		char principal[114];
		int all = 0;

		if (fzn_rpc_visit_who(c, principal, &all) == FZN_RPC_OK) {
			m_answering = m_visiting = true;
			m_refused = false;
			m_status->setText(all ? tr("Configuring %1.").arg(name)
			                      : tr("Configuring %1: what its owner lets you.").arg(name));
			m_beside->setVisible(all != 0);
		}
	}
	m_leave->setVisible(m_visiting);
	m_target->visiting = m_visiting;
	if (m_visiting) {
		m_let->hide();
		return;
	}
	m_refused = !m_answering && m_target->remote && rc == FZN_RPC_ERR_NOT_AUTHORIZED;
	if (m_answering)
		m_status->setText(m_target->remote ? tr("Configuring %1.").arg(name) : tr("Configuring this machine."));
	else if (m_refused)
		m_status->setText(tr("%1 takes no changes from your other devices.").arg(name));
	else if (m_target->remote && c->answered)
		m_status->setText(tr("%1 is not reached: %2").arg(name, QString::fromUtf8(c->error)));
	else
		m_status->setText(tr("This machine's node did not answer."));
	m_let->setVisible(m_refused);
}

bool fzn_connect_view::let_it()
{
	if (!m_target->remote)
		return false;
	const QByteArray arg = QByteArray("setting host=") + m_target->at.host + " remote/admin on";
	const char *rest = nullptr;
	size_t rest_len = 0;

	if (fzn_rpc_node(&m_target->here.c, "set", arg.constData(), (size_t)arg.size(), &rest, &rest_len) != FZN_RPC_OK) {
		m_status->setText(tr("Not allowed: %1").arg(QString::fromUtf8(m_target->here.c.error)));
		return false;
	}
	m_status->setText(tr("%1 is told, and takes it up within a minute. Choose it again then.")
	                          .arg(m_machines->currentText()));
	m_let->hide();
	return true;
}

bool fzn_connect_view::add_beside()
{
	char code[512];
	const QString name = m_machines->currentText();

	if (!m_visiting || m_beside->isHidden())
		return false;
	if (fzn_rpc_device_invite(&m_target->there.c, code, sizeof code) != FZN_RPC_OK) {
		m_status->setText(tr("%1 makes no code: %2").arg(name, QString::fromUtf8(m_target->there.c.error)));
		return false;
	}
	m_beside_note->setText(tr("On the new machine, join with this code within ten minutes. It is then one more beside %1, with the "
	                          "same people let in, and none of your own devices.").arg(name));
	m_beside_code->setText(QString::fromLatin1(code));
	m_beside_code->setProperty("of", chosen());
	m_beside_qr->show_text(QString::fromLatin1(code), FZN_QR_LEVEL_M);
	m_beside_qr->setVisible(m_beside_qr->has_code());
	m_beside_box->show();
	return true;
}

QString fzn_connect_view::beside_code() const { return m_beside_box->isHidden() ? QString() : m_beside_code->text(); }
bool fzn_connect_view::offers_beside() const { return !m_beside->isHidden(); }

bool fzn_connect_view::answering() const { return m_answering; }
void fzn_connect_view::on_changed(std::function<void()> changed) { m_changed = std::move(changed); }
QString fzn_connect_view::status() const { return (m_form->isHidden() ? m_status : m_answer)->text(); }
bool fzn_connect_view::offers_to_let() const { return !m_let->isHidden(); }

void fzn_connect_view::show_form(bool shown, const QString &host, bool asked)
{
	const QSignalBlocker quiet(m_machines);
	const QString row = host.isEmpty() ? QString::fromLatin1(ANOTHER) : QLatin1String(AGAIN) + host;

	m_again = shown ? host : QString();
	m_code_label->setVisible(host.isEmpty());
	m_code->setVisible(host.isEmpty());
	m_forget->setVisible(!host.isEmpty());
	if (host.isEmpty()) {
		/* NOTHING OF ONE BEFORE, whose name would be this one's. */
		m_name->clear();
		m_who->clear();
		m_myself->setChecked(false);
		m_intro->setText(tr("Log in at a machine that is not one of yours. Whoever looks after it gives you "
		                    "its code, a name and a password."));
	}

	if (shown)
		m_form_turn++;
	m_form->setVisible(shown);
	m_password->clear();
	m_answer->clear();
	m_machines->setCurrentIndex(qMax(0, m_machines->findData(shown ? row : chosen())));
	if (shown) {
		m_let->hide();
		m_leave->hide();
		m_status->clear();
		m_status->hide(); /* its room to the machine's name */
		/* NOBODY ASKED FOR IT, sec 2199: a login that ended while its page was
		 * being typed in took the next keys, into a password's field. */
		QWidget *const at = QApplication::focusWidget();

		QLineEdit *const field = host.isEmpty() ? m_code : m_password;

		if (asked)
			fzn_type_here(field);
		else if (!at || at == this || isAncestorOf(at))
			field->setFocus(); /* keyboard-not: nobody asked for it */
	} else {
		m_waits->stop();
		m_entering.clear();
		look();
	}
}

bool fzn_connect_view::log_in(const QString &code, const QString &who, const QString &password)
{
	m_form->show();
	const QString name = who.trimmed();
	const QByteArray principal = (name.contains(QLatin1Char(':')) ? name : QStringLiteral("login:") + name).toUtf8();
	QByteArray secret = password.toUtf8();
	char host[65];

	const bool myself = name.isEmpty() && password.isEmpty();

	if (code.trimmed().isEmpty() || (!myself && (name.isEmpty() || password.isEmpty()))) {
		m_answer->setText(tr("The code, the name and the password are all needed."));
		return false;
	}
	const int rc = fzn_rpc_visit(&m_target->here.c, code.trimmed().toLatin1().constData(),
	                             myself ? nullptr : principal.constData(), secret.constData(), host);
	secret.fill('\0');
	if (rc != FZN_RPC_OK) {
		m_answer->setText(m_target->here.c.answered ? tr("Not logged in: %1").arg(QString::fromUtf8(m_target->here.c.error))
		                                            : tr("This machine's node did not answer."));
		return false;
	}
	m_entering = QString::fromLatin1(host);
	m_entering_turn = m_form_turn;
	m_entering_name = m_name->text();
	m_entering_again = m_again;
	m_turns = 0;
	m_enter->setEnabled(false);
	m_answer->setText(tr("Logging in..."));
	m_waits->start();
	return true;
}

bool fzn_connect_view::logging_in() const { return !m_entering.isEmpty(); }

void fzn_connect_view::look_in()
{
	std::vector<fzn_rpc_visit_t> visits;
	const fzn_rpc_visit_t *mine = nullptr;
	bool asking = false;

	if (!logging_in())
		return;
	(void)fzn_gui_every(visits, [this](fzn_rpc_visit_t *rows, size_t room, size_t *n) {
		return fzn_rpc_visits(&m_target->here.c, rows, room, n);
	});
	for (size_t i = 0; i < visits.size(); i++)
		if (m_entering == QLatin1String(visits[i].host)) {
			asking = asking || visits[i].state == FZN_RPC_VISIT_ASKING;
			/* THE NEWEST: one may be in there already by another name. */
			if (!mine || visits[i].in_s <= mine->in_s)
				mine = &visits[i];
		}
	if ((asking || !mine) && ++m_turns < LOOKS_MAX)
		return;
	const QString host = m_entering;
	/* THE FORM IT WAS ASKED FROM, STILL THE ONE SHOWN (sec 2024): else the
	 * person has moved on -- another machine chosen, another form opened --
	 * and the answer, said on what was open now, read as that one's; let
	 * in, the window went to the machine logged in at, away from the one
	 * chosen meanwhile. */
	const bool here = !m_form->isHidden() && m_form_turn == m_entering_turn;
	const QString where = mine && mine->where[0] ? QString::fromUtf8(mine->where)
	                                             : called(host, tr("a device %1").arg(host.left(8)));

	m_waits->stop();
	m_entering.clear();
	m_enter->setEnabled(true);
	if (!here) {
		QLabel *line = m_form->isHidden() ? m_status : m_answer;
		QString name = m_entering_name.trimmed();

		while (name.toUtf8().size() > NAME_BYTES)
			name.chop(1);
		if (!asking && mine && mine->state == FZN_RPC_VISIT_IN) {
			if (!name.isEmpty() || !m_entering_again.isEmpty())
				(void)fzn_rpc_visited_name(&m_target->here.c, host.toLatin1().constData(), name.toUtf8().constData());
			refresh();
			const int row = m_machines->findData(host);
			line->setText(tr("Logged in at %1. Choose it to configure it.")
			                      .arg(row >= 0 ? m_machines->itemText(row) : where));
			return;
		}
		line->setText(tr("At %1: %2").arg(where, !asking && mine && mine->state == FZN_RPC_VISIT_REFUSED
		                                                 ? tr("That name and password are not let in there.")
		                                         : !asking && mine && mine->state == FZN_RPC_VISIT_BUSY
		                                                 ? tr("Too many are logging in there. Try again in a moment.")
		                                                 : tr("it did not answer.")));
		return;
	}
	if (!asking && mine && mine->state == FZN_RPC_VISIT_IN) {
		QString name = m_name->text().trimmed();

		while (name.toUtf8().size() > NAME_BYTES)
			name.chop(1);

		m_form->hide();
		m_password->clear();
		/* WHAT THEY CALL IT, where they said: left empty for one known before,
		 * its name goes. */
		if (!name.isEmpty() || !m_again.isEmpty())
			(void)fzn_rpc_visited_name(&m_target->here.c, host.toLatin1().constData(), name.toUtf8().constData());
		m_again.clear();
		m_name->clear();
		const bool same = host == chosen();

		refresh();
		choose(host);
		/* IN AGAIN where the pages were: what they could not read is there now. */
		if (same && m_changed)
			m_changed();
		return;
	}
	if (!asking && mine && mine->state == FZN_RPC_VISIT_REFUSED)
		m_answer->setText(mine->principal[0] == 'f' && !strncmp(mine->principal, "fuzznet:", 8)
		                          ? tr("You are not let in there without a name and a password.")
		                          : tr("That name and password are not let in there."));
	else if (!asking && mine && mine->state == FZN_RPC_VISIT_BUSY)
		m_answer->setText(tr("Too many are logging in there. Try again in a moment."));
	else
		m_answer->setText(m_again.isEmpty()
		                          ? tr("That machine did not answer: it is off or out of reach, or lets nobody log in.")
		                          : tr("That machine did not answer: it is off or out of reach, or its code was changed. "
		                               "Whoever looks after it has the new one, for \"Another machine...\"."));
}

/* WHERE THEY WERE LET IN BEFORE, the latest first. A node from before sec 1845
 * lists none. */
void fzn_connect_view::list_before()
{
	std::vector<fzn_rpc_visited_t> rows;

	m_before.clear();
	if (fzn_gui_every(rows, [this](fzn_rpc_visited_t *at, size_t room, size_t *n) {
		    return fzn_rpc_visited(&m_target->here.c, at, room, n);
	    }) != FZN_RPC_OK)
		return;
	std::stable_sort(rows.begin(), rows.end(),
	                 [](const fzn_rpc_visited_t &a, const fzn_rpc_visited_t &b) { return a.at_s > b.at_s; });
	for (const fzn_rpc_visited_t &r : rows)
		m_before.append({ QString::fromLatin1(r.host), QString::fromUtf8(r.principal), QString::fromUtf8(r.where),
		                  QString::fromUtf8(r.name) });
}

/* What they call the machine `host`, or `otherwise`. */
QString fzn_connect_view::called(const QString &host, const QString &otherwise) const
{
	for (const before &b : m_before)
		if (b.host == host && !b.name.isEmpty())
			return b.name;
	return otherwise;
}

bool fzn_connect_view::again(const QString &host, bool asked)
{
	for (const before &b : std::as_const(m_before)) {
		if (b.host != host)
			continue;
		const bool myself = b.principal.startsWith(QStringLiteral("fuzznet:"));

		show_form(true, host, asked);
		m_intro->setText(tr("Log in again at %1.").arg(b.name.isEmpty() ? b.where : tr("%1, %2").arg(b.name, b.where)));
		m_myself->setChecked(myself);
		m_who->setText(myself ? QString() : shown_name(b.principal.toUtf8().constData()));
		m_name->setText(b.name);
		return true;
	}
	return false;
}

/* THE LOGIN AT THE CHOSEN MACHINE IS OVER, its time up or put out: asked for
 * again where it was, and that machine still the one chosen -- a page that went
 * back to this machine by itself would be changing the wrong one. */
void fzn_connect_view::offer_again()
{
	const QString host = chosen();

	if (host.isEmpty() || logging_in())
		return;
	refresh();
	/* A FORM OPEN IS SOMEBODY'S, sec 2199: opened for another machine, it was made
	 * this one's, and the code and the password typed in it went. */
	if (!m_form->isHidden()) {
		if (!m_visited.contains(host) && m_again != host && m_answer->text().isEmpty())
			m_answer->setText(tr("Your login at %1 is over.").arg(called(host, tr("that machine"))));
		return;
	}
	if (!m_visited.contains(host) && again(host, false))
		m_intro->setText(tr("Your login at %1 is over. Log in again to go on.")
		                         .arg(called(host, tr("that machine"))));
}

bool fzn_connect_view::forget()
{
	if (m_again.isEmpty())
		return false;
	if (fzn_rpc_visited_forget(&m_target->here.c, m_again.toLatin1().constData()) != FZN_RPC_OK) {
		m_answer->setText(tr("Not forgotten: %1").arg(QString::fromUtf8(m_target->here.c.error)));
		return false;
	}
	show_form(false);
	refresh();
	return true;
}

void fzn_connect_view::call_it(const QString &name) { m_name->setText(name); }

bool fzn_connect_view::leave()
{
	if (!m_target->remote || !m_visiting)
		return false;
	if (fzn_rpc_visit_leave(&m_target->here.c, m_target->at.host) != FZN_RPC_OK) {
		m_status->setText(tr("Not left: %1").arg(QString::fromUtf8(m_target->here.c.error)));
		return false;
	}
	choose(QString());
	refresh();
	return true;
}

bool fzn_connect_view::asks_for_login() const { return !m_form->isHidden(); }
bool fzn_connect_view::offers_to_leave() const { return !m_leave->isHidden(); }
