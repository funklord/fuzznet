/* Adding a device to this user's hosts, as a widget: gui/devices_view.h, sec 1122. */
#include "devices_view.h"
#include "tab_as_read.h"
#include "words_button.h"
#include "type_here.h"
#include "answer_near.h"
#include "compact.h"
#include "own_address_row.h"
#include "plain_label.h"
#include <qtkit/qtkit_sheet.h>
#include <qtkit/qtkit_flow_layout.h>
#include "keep_place.h"

#include "pair_view.h"
#include "qr_view.h"
#include "rpc_ask.h"

#include <qtkit/qtkit_activity.h>
#include <qtkit/qtkit_wrapping_check.h>

#include <QByteArray>
#include <QDateTime>
#include <QImage>
#include <QCheckBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QLocale>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QStandardPaths>
#include <QTextOption>
#include <QTimer>
#include <QVBoxLayout>
#include <QVector>
#if QT_CONFIG(process)
#include <QProcess>
#endif

#include <array>
#include <vector>

#include <string.h>

extern "C" {
#include "../local/deploy.h"
#include "../node/invite.h"
}

/* HOW LONG A LOOK WAITS for hosts to answer before listing them, sec 1288:
 * an answer on one network comes back in milliseconds. */
#define FOUND_WAIT_MS 1500
/* An offer's window, fuzznet's default. */
#define OFFER_S 300u
/* One command over ssh, sec 1897: the login is given 15 s of it. */
#define DEPLOY_STEP_MS 60000

struct fzn_devices_view::keys {
	QVector<QByteArray> waiting; /* each waiting device's key, 32 bytes */
};

/* AS TALL AS WHAT IT HOLDS: three lists that each took a share of the window were mostly
 * empty (sec 1897). */
static void fit_rows(QListWidget *list)
{
	list->setSizeAdjustPolicy(QAbstractScrollArea::AdjustToContents);
	list->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Maximum);
	list->updateGeometry();
}

static QString failed_words(const fzn_gui_rpc *r)
{
	return QString::fromUtf8(fzn_gui_rpc_silent(r));
}

fzn_devices_view::fzn_devices_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc), m_keys(new keys)
{
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);

	/* THE CODE, sec 1409: some 150 characters with no space, which a
	 * label's word wrap cannot break, so the page scrolled sideways at a
	 * phone's width (fuzzypickles, fuzznet inbox 20261123T1250Z). Read-only
	 * text wrapping anywhere keeps it inside the width and selectable
	 * whole; hidden until there is a code. */
	m_code = new QPlainTextEdit(this);
	m_code->setReadOnly(true);
	m_code->setLineWrapMode(QPlainTextEdit::WidgetWidth);
	m_code->setWordWrapMode(QTextOption::WrapAnywhere);
	m_code->setAccessibleName(tr("The code for the new device"));
	m_code->setMaximumHeight(m_code->fontMetrics().lineSpacing() * 4 + 2 * m_code->frameWidth() + 8);
	m_code->hide();
	m_qr = new fzn_qr_view(this);
	m_invite = new QPushButton(tr("Make a code"), this);
	m_invite->setAccessibleName(tr("Make a code for a new device"));
	m_ssh = new fzn_words_button(tr("Or put it on a machine over ssh..."), this);
	m_ssh->setCheckable(true);
	m_ssh->setVisible(can_deploy());
	m_ssh_fields = new QWidget(this);
	m_ssh_at = new QLineEdit(m_ssh_fields);
	m_ssh_at->setPlaceholderText(tr("user@machine, or a name from your ssh settings"));
	m_ssh_at->setAccessibleName(tr("The machine, as ssh reaches it"));
	m_ssh_users = new QLineEdit(m_ssh_fields);
	m_ssh_users->setPlaceholderText(tr("other users there too, as root, backup"));
	m_ssh_users->setAccessibleName(tr("Other users on that machine, whom you become there without a password"));
	m_ssh_go = new QPushButton(tr("Put it there"), m_ssh_fields);
	m_ssh_said = fzn_plain_label(m_ssh_fields);
	m_ssh_said->setWordWrap(true);
	m_open = new QListWidget(this);
	m_open->setAccessibleName(tr("Codes nobody has used yet"));
	m_end_invite = new QPushButton(tr("End the code chosen"), this);
	m_confirm = new qtkit_wrapping_check(tr("Ask me before a device joins"), this);
	m_confirm_note = fzn_plain_label(this);
	m_confirm_note->setWordWrap(true);
	m_waiting = new QListWidget(this);
	m_waiting->setAccessibleName(tr("Devices waiting to join"));
	m_let_in = new QPushButton(tr("Let in"), this);
	m_turn_away = new QPushButton(tr("Turn away"), this);
	m_refresh = new QPushButton(tr("Refresh"), this);
	/* THE JOINING HALF, sec 2004: the same widget an app whose node has not
	 * joined shows alone, said here as the other way round from the code. */
	m_pair = new fzn_pair_view(ask, ask_ctx, this);
	m_pair->set_intro(tr("Or join this device to your other hosts with their code:"));
	/* IN LINE WITH THE PAGE, whose own margin it sits inside. */
	fzn_no_margins(m_pair->layout());
	m_offer = new fzn_words_button(tr("Let a device on this network find this host"), this);
	m_look = new fzn_words_button(tr("Look for my hosts on this network"), this);
	m_found = new QListWidget(this);
	m_found->setAccessibleName(tr("Hosts found on this network"));
	m_found->hide();
	m_join_found = new fzn_words_button(tr("Ask to join the host chosen"), this);
	m_join_found->hide();
	m_look_timer = new QTimer(this);
	m_look_timer->setSingleShot(true);
	m_look_timer->setInterval(FOUND_WAIT_MS);
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);

	auto *make = new qtkit_flow_layout(nullptr, 0, -1, -1);
	make->addWidget(m_invite);
	auto *answer_row = new qtkit_flow_layout(nullptr, 0, -1, -1);
	answer_row->addWidget(m_let_in);
	answer_row->addWidget(m_turn_away);
	answer_row->addWidget(m_refresh);
	/* WRAPPED, so a sentence never sets the view's width (sec 1120). */
	auto *intro = fzn_plain_label(tr("Add a device: give it a code made here."), this);
	intro->setWordWrap(true);
	/* THE EXPIRY A LINE OF ITS OWN: at the end of the sentence above, a
	 * terminal's 80 columns cut it off. */
	auto *expiry = fzn_plain_label(tr("A code is good for ten minutes."), this);
	expiry->setWordWrap(true);
	auto *col = new QVBoxLayout(this);
	col->addWidget(intro);
	col->addWidget(expiry);
	col->addLayout(make);
	/* NO CODE CARRIED, sec 1288: on one network, the device finds this
	 * host itself. A row of its own, a phone's width. */
	col->addWidget(m_offer, 0, Qt::AlignLeft);
	/* WHERE THIS DEVICE IS REACHED, sec 2208, offered where either was refused for want of it. */
	m_address_row = new fzn_own_address_row(m_rpc, [this](const QString &typed) { (void)use_address(typed); }, this);
	col->addWidget(m_address_row);
	col->addWidget(m_code);
	col->addWidget(m_qr);
	/* OVER SSH, folded away until it is asked for: two fields and what came of it. */
	col->addWidget(m_ssh, 0, Qt::AlignLeft);
	{
		auto *in = new QVBoxLayout(m_ssh_fields);
		auto *what = fzn_plain_label(tr("A code for that machine alone is left there, good for a month. A fuzznet "
		                                "program installed there later joins by it at its first start."),
		                             m_ssh_fields);
		auto *go = new qtkit_flow_layout(nullptr, 0, -1, -1);

		what->setWordWrap(true);
		fzn_no_margins(in);
		in->addWidget(what);
		in->addWidget(m_ssh_at);
		in->addWidget(m_ssh_users);
		go->addWidget(m_ssh_go);
		in->addLayout(go);
		in->addWidget(m_ssh_said);
	}
	m_ssh_fields->hide();
	col->addWidget(m_ssh_fields);
	m_open_head = fzn_plain_sentence(tr("Codes nobody has used yet"), this);
	col->addWidget(m_open_head);
	col->addWidget(m_open);
	col->addWidget(m_end_invite, 0, Qt::AlignLeft);
	for (QWidget *w : { (QWidget *)m_open_head, (QWidget *)m_open, (QWidget *)m_end_invite })
		w->hide();
	col->addWidget(m_confirm);
	col->addWidget(m_confirm_note);
	/* THE LIST AND ITS ANSWERS WHILE A DEVICE WAITS (sec 1705's second
	 * pass): with nobody waiting the status says so in a line, and an
	 * empty list with two greyed buttons took a phone's room. Refresh
	 * stays, the way to look again. */
	m_waiting_head = fzn_plain_label(tr("Waiting to join"), this);
	col->addWidget(m_waiting_head);
	col->addWidget(m_waiting);
	col->addLayout(answer_row);
	show_waiting(false);
	col->addWidget(m_pair);
	col->addWidget(m_look, 0, Qt::AlignLeft);
	col->addWidget(m_found);
	col->addWidget(m_join_found, 0, Qt::AlignLeft);
	col->addWidget(m_status);
	col->addStretch(1);

	connect(m_invite, &QPushButton::clicked, [this]() { invite(); });
	connect(m_ssh, &QPushButton::toggled, [this](bool on) {
		m_ssh_fields->setVisible(on);
		if (on)
			fzn_type_here(m_ssh_at);
	});
	auto go = [this]() {
		if (deploying())
			stop_deploy();
		else
			deploy(m_ssh_at->text(), m_ssh_users->text());
	};
	connect(m_ssh_go, &QPushButton::clicked, go);
	connect(m_ssh_at, &QLineEdit::returnPressed, [this, go]() { deploying() ? (void)0 : go(); });
	connect(m_ssh_users, &QLineEdit::returnPressed, [this, go]() { deploying() ? (void)0 : go(); });
	connect(m_open, &QListWidget::currentRowChanged, [this](int row) { m_end_invite->setEnabled(row >= 0); });
	qtkit_choose_by_screen_reader(m_open, nullptr);
	connect(m_end_invite, &QPushButton::clicked, [this]() { end_invite(m_open->currentRow()); });
	/* A CLICK, not a toggle: setting the box from what the node said must
	 * not write it back. */
	connect(m_confirm, &QCheckBox::clicked, [this](bool on) { set_confirm(on); });
	connect(m_waiting, &QListWidget::currentRowChanged, [this](int r) { select_waiting(r); });
	/* A SCREEN READER CHOOSES TOO, sec 1423: its double tap only selects. */
	qtkit_choose_by_screen_reader(m_waiting, nullptr);
	connect(m_let_in, &QPushButton::clicked, [this]() { answer(true); });
	connect(m_turn_away, &QPushButton::clicked, [this]() { answer(false); });
	connect(m_refresh, &QPushButton::clicked, [this]() { refresh(); });
	connect(m_offer, &QPushButton::clicked, [this]() { m_offering ? end_offer() : offer(); });
	/* THE WINDOW CLOSES OF ITSELF on the node's side; the button follows. */
	m_offer_timer = new QTimer(this);
	m_offer_timer->setSingleShot(true);
	m_offer_timer->setInterval(OFFER_S * 1000);
	connect(m_offer_timer, &QTimer::timeout, [this]() {
		m_offering = false;
		m_offer->setText(tr("Let a device on this network find this host"));
	});
	connect(m_look, &QPushButton::clicked, [this]() { look(); });
	connect(m_look_timer, &QTimer::timeout, [this]() { show_found(); });
	connect(m_join_found, &QPushButton::clicked, [this]() { join_found(m_found->currentRow()); });
	connect(m_found, &QListWidget::currentRowChanged, [this](int row) { m_join_found->setEnabled(row >= 0); });
	m_qr->hide();
	select_waiting(-1);
	/* AN ACT's ANSWER UNDER THE ACT, sec 1731. */
	fzn_answer_near(this, m_status);
	fzn_tab_as_read(this);
}

fzn_devices_view::~fzn_devices_view()
{
	if (m_deploy)
		stop_deploy();
	delete m_keys;
	delete m_rpc;
}

/* WHAT THE SWITCH MEANS, said beside it: off is anyone holding the code. */
static QString confirm_words(bool on)
{
	return on ? QObject::tr("A device that holds a code waits below until you let it in.")
	          : QObject::tr("Whoever holds a code joins without asking you.");
}

bool fzn_devices_view::refresh()
{
	int on = 0;
	std::vector<std::array<uint8_t, 32>> keys(16);
	size_t count = 0, i;
	fzn_keep_answer answer(m_status);

	if (fzn_rpc_device_confirm_get(&m_rpc->c, &on) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		fzn_keep_answer::said(m_status);
		return m_rpc->c.answered;
	}
	m_confirm->setChecked(on != 0);
	m_confirm_note->setText(confirm_words(on != 0));
	int rc;

	/* AS MANY AS WAIT, told how many and asked again with room (sec 1825). */
	while ((rc = fzn_rpc_device_waiting(&m_rpc->c, reinterpret_cast<uint8_t(*)[32]>(keys.data()), keys.size(), &count))
	       == FZN_RPC_ERR_BUFFER_TOO_SMALL)
		keys.resize(count);
	if (rc != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		fzn_keep_answer::said(m_status);
		return m_rpc->c.answered;
	}
	/* THE PERSON'S PLACE AND THEIR LAST ANSWER, kept across the refill
	 * (sec 1225). */
	fzn_keep_place place(m_waiting);
	m_waiting->clear();
	m_keys->waiting.clear();
	for (i = 0; i < count; i++) {
		m_waiting->addItem(QString::fromLatin1(QByteArray((const char *)keys[i].data(), 8).toHex()));
		m_keys->waiting.append(QByteArray((const char *)keys[i].data(), 32));
	}
	m_status->setText(count ? QString() : tr("No device is waiting to join."));
	fit_rows(m_waiting);
	show_waiting(count > 0);
	select_waiting(place.restore());
	answer.restore();
	/* After the answer is put back: a code on the page gone bad is the newer news. */
	refresh_invites();
	return true;
}

void fzn_devices_view::show_waiting(bool any)
{
	for (QWidget *w : { (QWidget *)m_waiting_head, (QWidget *)m_waiting, (QWidget *)m_let_in,
	                    (QWidget *)m_turn_away })
		w->setVisible(any);
}

/* ---- the codes nobody has used, sec 1897 ------------------------------------------ */

struct invites_shown {
	QStringList lines, ids;
	/* All of them, and which nobody has asked with. */
	QStringList listed, open;
};

/* ONE THAT WAITS is in the list that answers it, and passed over here. */
static void invite_shown(void *ctx, const fzn_rpc_invite_t *one)
{
	invites_shown *shown = static_cast<invites_shown *>(ctx);
	const QString until = QLocale().toString(QDateTime::fromSecsSinceEpoch((qint64)one->expires_at_s), QLocale::ShortFormat);
	const QString machine = QString::fromLatin1(one->machine);
	const bool granted = one->state == FZN_RPC_INVITE_GRANTED;

	shown->listed << QString::fromLatin1(one->id);
	if (one->state == FZN_RPC_INVITE_OPEN)
		shown->open << QString::fromLatin1(one->id);
	if (one->state == FZN_RPC_INVITE_WAITS)
		return;
	if (machine.isEmpty())
		shown->lines << (granted ? QObject::tr("let in, not come yet, until %1") : QObject::tr("for any device, until %1")).arg(until);
	else
		shown->lines << (granted ? QObject::tr("for %1: let in, not come yet, until %2") : QObject::tr("for %1, until %2"))
		                        .arg(machine, until);
	shown->ids << QString::fromLatin1(one->id);
}

/* THIS USER'S DEVICES NOT IN `m_hosts_before`, by name, and by key where one has none yet;
 * `keep` makes those here now that list. Empty where they would not be read. */
QStringList fzn_devices_view::hosts_new(bool keep)
{
	fzn_gui_siblings hosts;
	QStringList out;

	if (fzn_gui_sibling_list(&m_rpc->c, &hosts) != FZN_RPC_OK)
		return out;
	for (const fzn_rpc_sibling_entry_t &h : hosts.entries) {
		const QByteArray key((const char *)h.host_pubkey, 32);
		const QString shown = QString::fromLatin1(key.left(8).toHex());
		const QString name = QString::fromUtf8(h.name, (int)h.name_len);

		if (keep)
			m_hosts_before << key;
		else if (!m_hosts_before.contains(key) && !h.out)
			out << (name.isEmpty() || name == shown ? tr("A new device, key %1,").arg(shown) : name);
	}
	return out;
}

bool fzn_devices_view::refresh_invites()
{
	invites_shown got;
	/* A NODE FROM BEFORE THE LIST, or silent: nothing is shown, and nothing said of it
	 * over what the rest of the view has to say. */
	const bool ok = fzn_rpc_invites(&m_rpc->c, invite_shown, &got) == FZN_RPC_OK;
	fzn_keep_place place(m_open, 0, Qt::UserRole);

	if (!ok) {
		got.lines.clear();
		got.ids.clear();
	}
	m_open->clear();
	m_open_ids = got.ids;
	for (int i = 0; i < got.ids.size(); i++) {
		auto *item = new QListWidgetItem(got.lines[i], m_open);

		item->setData(Qt::UserRole, got.ids[i]);
	}
	fit_rows(m_open);
	const int row = place.restore();
	m_open->setCurrentRow(row >= 0 && row < m_open_ids.size() ? row : -1);
	m_end_invite->setEnabled(m_open->currentRow() >= 0);
	for (QWidget *w : { (QWidget *)m_open_head, (QWidget *)m_open, (QWidget *)m_end_invite })
		w->setVisible(!m_open_ids.isEmpty());
	/* THE CODE ON THE PAGE, NO LONGER GOOD: a device asked with it, or it
	 * was ended or ran out. Its text and QR go, and the line says why, so
	 * nobody hands a dead code to the next device. */
	if (ok && !m_shown_id.isEmpty() && !got.open.contains(m_shown_id)) {
		const bool used = got.listed.contains(m_shown_id);
		const QStringList joined = used ? QStringList() : hosts_new(false);

		m_shown_id.clear();
		m_code->clear();
		m_code->hide();
		m_qr->show_text(QString(), FZN_QR_LEVEL_M);
		m_qr->hide();
		/* WHO CAME, sec 2208, not what may have become of the code: the person who made it
		 * is waiting to hear that. */
		m_status->setText(
		        used              ? tr("The code shown has been used: a device has asked to join with it. "
		                               "Make another for the next device.")
		        : joined.isEmpty() ? tr("The code shown lets nobody in now: it was used, ended, or ran out. "
		                                "Make another for the next device.")
		                           : tr("%1 has joined: it is one of your devices now. Make another code for the next one.")
		                                     .arg(joined.join(QStringLiteral(", "))));
	}
	if (ok)
		m_listed_ids = got.listed;
	return ok;
}

QStringList fzn_devices_view::open_invites() const
{
	QStringList rows;

	for (int i = 0; i < m_open->count(); i++)
		rows << m_open->item(i)->text();
	return rows;
}

bool fzn_devices_view::end_invite(int row)
{
	if (row < 0 || row >= m_open_ids.size())
		return false;
	const bool ok = fzn_rpc_invite_end(&m_rpc->c, m_open_ids[row].toLatin1().constData()) == FZN_RPC_OK;
	const QString why = ok ? tr("That code lets nobody in now.") : failed_words(m_rpc);

	refresh_invites();
	m_status->setText(why);
	return ok;
}

/* ---- put there over ssh, sec 1897 ------------------------------------------------- */

struct fzn_devices_view::deploying_t {
	fzn_deploy_t d;
	QString at, users;
	bool no_address = false; /* no code could be made, for want of one here */
#if QT_CONFIG(process)
	QProcess *p = nullptr;
	QTimer *limit = nullptr;
#endif
};

bool fzn_devices_view::can_deploy()
{
#if QT_CONFIG(process)
	return !QStandardPaths::findExecutable(QStringLiteral("ssh")).isEmpty();
#else
	return false;
#endif
}

bool fzn_devices_view::deploying() const { return m_deploy != nullptr; }
QStringList fzn_devices_view::deployed() const { return m_deployed; }

static QString code_needs_address() { return QObject::tr("The code tells the new device where this one is reached."); }

/* WHAT BECAME OF ONE USER THERE, in words. */
static QString deploy_words(const fzn_deploy_one_t &one, const QString &at)
{
	const QString who = one.user[0] ? QString::fromLatin1(one.user) : at;
	const QString detail = QString::fromUtf8(one.detail);

	switch (one.what) {
	case FZN_DEPLOY_PLACED:
		return QObject::tr("%1: the code is there.").arg(who);
	case FZN_DEPLOY_HAS_STORE:
		return QObject::tr("%1: left alone, as fuzznet keeps something there already (%2).").arg(who, detail);
	case FZN_DEPLOY_NO_SUDO:
		return QObject::tr("%1: left alone, as becoming them there asks for a password.").arg(who);
	case FZN_DEPLOY_UNREACHED:
		return QObject::tr("%1: ssh did not get there, or was not let in without a password.").arg(who);
	case FZN_DEPLOY_NO_INVITE:
		return QObject::tr("%1: this host made no code: %2").arg(who, detail);
	case FZN_DEPLOY_NOT_PLACED:
		return detail.isEmpty() ? QObject::tr("%1: the code could not be left there, and is ended.").arg(who)
		                        : QObject::tr("%1: the code could not be left there, and is ended: %2").arg(who, detail);
	case FZN_DEPLOY_STRANGE:
		break;
	}
	return QObject::tr("%1: the machine answered otherwise than expected: %2").arg(who, detail);
}

bool fzn_devices_view::deploy(const QString &at, const QString &users)
{
	if (m_deploy)
		return false;
	auto *run = new deploying_t;
	const int began = fzn_deploy_begin(&run->d, at.trimmed().toUtf8().constData(), users.toUtf8().constData());

	if (began != 1) {
		delete run;
		m_ssh_said->setText(began ? tr("Other users are names of letters, digits and . _ - with a comma between, "
		                               "%1 at most.").arg(FZN_DEPLOY_USERS_MAX)
		                          : tr("Write the machine as ssh takes it: user@machine, or a name from your ssh "
		                               "settings."));
		return false;
	}
	run->at = at.trimmed();
	run->users = users;
	m_deploy = run;
	m_deployed.clear();
	m_ssh_said->setText(tr("Asking %1...").arg(run->at));
	m_ssh_go->setText(tr("Stop"));
	m_ssh_at->setEnabled(false);
	m_ssh_users->setEnabled(false);
	deploy_step();
	return true;
}

/* THE NEXT COMMAND, or the end. Never waited for. */
void fzn_devices_view::deploy_step()
{
#if QT_CONFIG(process)
	const char *const *argv = nullptr;
	const char *input = nullptr;

	if (!fzn_deploy_next(&m_deploy->d, &argv, &input)) {
		deploy_over();
		return;
	}
	QStringList args;
	for (size_t i = 1; argv[i]; i++)
		args << QString::fromUtf8(argv[i]);
	m_deploy->p = new QProcess(this);
	m_deploy->limit = new QTimer(m_deploy->p);
	m_deploy->limit->setSingleShot(true);
	QProcess *p = m_deploy->p;
	/* A MACHINE THAT TAKES THE LOGIN AND SAYS NOTHING is given up on. */
	connect(m_deploy->limit, &QTimer::timeout, p, &QProcess::kill);
	connect(p, &QProcess::finished, this, [this](int code, QProcess::ExitStatus how) {
		deploy_took(how == QProcess::NormalExit ? code : -1);
	});
	/* NOT STARTED never finishes: heard from the loop, as `start` may say it inside itself. */
	auto unstarted = [this, p](QProcess::ProcessError e) {
		if (e == QProcess::FailedToStart && m_deploy && m_deploy->p == p)
			deploy_took(-1);
	};
	connect(p, &QProcess::errorOccurred, this, unstarted, Qt::QueuedConnection);
	p->setStandardErrorFile(QProcess::nullDevice());
	p->start(QString::fromUtf8(argv[0]), args);
	if (input)
		p->write(input);
	p->closeWriteChannel();
	m_deploy->limit->start(DEPLOY_STEP_MS);
#else
	deploy_over();
#endif
}

void fzn_devices_view::deploy_took(int status)
{
#if QT_CONFIG(process)
	fzn_deploy_one_t one;
	const QByteArray out = m_deploy->p->readAllStandardOutput().left((qsizetype)FZN_DEPLOY_OUT_MAX);

	m_deploy->p->deleteLater();
	m_deploy->p = nullptr;
	if (fzn_deploy_took(&m_deploy->d, &m_rpc->c, status, out.constData(), &one)) {
		m_deployed << deploy_words(one, m_deploy->at);
		m_deploy->no_address |= one.what == FZN_DEPLOY_NO_INVITE && fzn_own_address_row::wanted(QString::fromUtf8(one.detail));
		m_ssh_said->setText(m_deployed.join(QLatin1Char('\n')));
	}
	deploy_step();
#else
	(void)status;
#endif
}

void fzn_devices_view::deploy_over()
{
	const QString at = m_deploy->at, users = m_deploy->users;
	const bool no_address = m_deploy->no_address;

	delete m_deploy;
	m_deploy = nullptr;
	m_ssh_go->setText(tr("Put it there"));
	m_ssh_at->setEnabled(true);
	m_ssh_users->setEnabled(true);
	refresh_invites();
	if (no_address) {
		m_address_then = [this, at, users]() { return deploy(at, users); };
		m_status->setText(m_address_row->offer(code_needs_address()));
	}
}

void fzn_devices_view::stop_deploy()
{
	if (!m_deploy)
		return;
#if QT_CONFIG(process)
	if (QProcess *p = m_deploy->p) {
		p->disconnect(this);
		p->kill();
		p->waitForFinished(1000);
		p->deleteLater();
		m_deploy->p = nullptr;
	}
#endif
	fzn_deploy_stop(&m_deploy->d, &m_rpc->c);
	m_deployed << tr("Stopped.");
	m_ssh_said->setText(m_deployed.join(QLatin1Char('\n')));
	deploy_over();
}

/* A REFUSAL SAID, and where it is for want of an address one offered (sec 2208): a new
 * device has none, and "this host has no net/address to invite to" left nothing to press. */
void fzn_devices_view::refused_for_address(const QString &lead, std::function<bool()> then)
{
	const QString refused = failed_words(m_rpc);

	if (!fzn_own_address_row::wanted(refused)) {
		m_status->setText(refused);
		return;
	}
	m_address_then = std::move(then);
	m_status->setText(m_address_row->offer(lead));
}

/* WHAT WAS MADE, SAID, and that it carries an address this device has left, where it does:
 * a code from a phone since moved kept the new device asking for minutes, and nobody said why. */
void fzn_devices_view::say_made(const QString &words, std::function<bool()> again)
{
	const QString left = m_address_row->left();

	m_address_then = left.isEmpty() ? nullptr : std::move(again);
	m_status->setText(left.isEmpty() ? words : words + QLatin1Char(' ') + left);
}

QStringList fzn_devices_view::addresses() const { return m_address_row->offered(); }

bool fzn_devices_view::use_address(const QString &typed)
{
	const QString why = m_address_row->write(typed);

	if (!why.isEmpty()) {
		m_status->setText(why);
		return false;
	}
	const std::function<bool()> then = std::exchange(m_address_then, nullptr);
	return then && then();
}

bool fzn_devices_view::invite()
{
	char code[512];
	const QStringList before = m_listed_ids;

	if (fzn_rpc_device_invite(&m_rpc->c, code, sizeof code) != FZN_RPC_OK) {
		refused_for_address(code_needs_address(), [this]() { return invite(); });
		return false;
	}
	m_shown_id.clear();
	m_hosts_before.clear();
	(void)hosts_new(true);
	m_code->setPlainText(QString::fromLatin1(code));
	m_code->show();
	/* M: a code photographed off a screen, at arm's length. */
	m_qr->show_text(QString::fromLatin1(code), FZN_QR_LEVEL_M);
	m_qr->show();
	/* WHICH NAME IS THIS CODE'S: the one new to the list. Two new at once
	 * (another made one meanwhile) cannot be told apart, and the code is
	 * then left as it is. */
	if (refresh_invites()) {
		QStringList fresh;
		for (const QString &id : m_listed_ids)
			if (!before.contains(id))
				fresh << id;
		if (fresh.size() == 1)
			m_shown_id = fresh.first();
	}
	say_made(tr("Give this code to the new device within ten minutes."), [this]() { return invite(); });
	return true;
}

bool fzn_devices_view::offer()
{
	if (fzn_rpc_device_offer(&m_rpc->c, OFFER_S) != FZN_RPC_OK) {
		refused_for_address(tr("A device that finds this one is told where it is reached."), [this]() { return offer(); });
		return false;
	}
	say_made(tr("For five minutes, a device on this network that looks for hosts finds this "
	            "one. It waits under \"Waiting to join\" until you let it in: compare the key "
	            "it shows with the one listed here."),
	         [this]() { return offer(); });
	m_offering = true;
	m_offer->setText(tr("Stop letting devices find this host"));
	m_offer_timer->start();
	refresh();
	return true;
}

bool fzn_devices_view::end_offer()
{
	if (fzn_rpc_device_offer_end(&m_rpc->c) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	m_offering = false;
	m_offer_timer->stop();
	m_offer->setText(tr("Let a device on this network find this host"));
	m_status->setText(tr("No device on this network finds this host now."));
	return true;
}

bool fzn_devices_view::look()
{
	m_found->clear();
	m_found_codes.clear();
	m_found->hide();
	m_join_found->hide();
	if (fzn_rpc_device_look(&m_rpc->c) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	m_status->setText(tr("Looking for hosts on this network..."));
	m_look_timer->start();
	return true;
}

int fzn_devices_view::show_found()
{
	std::vector<fzn_rpc_offer_t> hosts(16);
	size_t n = 0;
	int rc;

	/* AS MANY AS ANSWERED, told how many and asked again with room (sec 1825). */
	while ((rc = fzn_rpc_device_found(&m_rpc->c, hosts.data(), hosts.size(), &n)) == FZN_RPC_ERR_BUFFER_TOO_SMALL)
		hosts.resize(n);
	if (rc != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		return 0;
	}
	m_found->clear();
	m_found_codes.clear();
	for (size_t i = 0; i < n; i++) {
		/* THE NAME AND THE KEY, so a person compares the key with what the
		 * host shows before asking it -- a name anyone can claim. */
		m_found->addItem(tr("%1 -- key %2").arg(QString::fromUtf8(hosts[i].name),
		                                        QString::fromLatin1(hosts[i].fingerprint)));
		m_found_codes << QString::fromLatin1(hosts[i].code);
	}
	fit_rows(m_found);
	m_found->setVisible(n > 0);
	m_join_found->setVisible(n > 0);
	/* ONE ALONE IS CHOSEN, and of several none, sec 2199: the first was, and whose
	 * it is only its key says -- on a network of others', anybody's. */
	m_found->setCurrentRow(n == 1 ? 0 : -1);
	m_join_found->setEnabled(n == 1);
	m_status->setText(n ? tr("Choose your host, check its key, and ask to join.")
	                    : tr("No host on this network is letting devices find it. On the host, choose "
	                         "\"Let a device on this network find this host\", then look again."));
	return (int)n;
}

bool fzn_devices_view::join_found(int row)
{
	if (row < 0 || row >= m_found_codes.size())
		return false;
	return join(m_found_codes[row]);
}

QStringList fzn_devices_view::found() const
{
	QStringList rows;

	for (int i = 0; i < m_found->count(); i++)
		rows << m_found->item(i)->text();
	return rows;
}

bool fzn_devices_view::set_confirm(bool on)
{
	/* SHOWN AS ASKED, as a click shows it, and put back if refused. */
	m_confirm->setChecked(on);
	if (fzn_rpc_device_confirm_set(&m_rpc->c, on ? 1 : 0) != FZN_RPC_OK) {
		m_confirm->setChecked(!on);
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	m_confirm->setChecked(on);
	m_confirm_note->setText(confirm_words(on));
	m_status->setText(QString());
	return true;
}

void fzn_devices_view::select_waiting(int row)
{
	bool chosen = row >= 0 && row < m_keys->waiting.size();
	if (chosen && m_waiting->currentRow() != row)
		m_waiting->setCurrentRow(row);
	/* NOTHING CHOSEN CLEARS THE ROW TOO: an act reads the current row, and a
	 * refresh no longer clears it (sec 1225). */
	if (!chosen && m_waiting->currentRow() >= 0)
		m_waiting->setCurrentRow(-1);
	m_let_in->setEnabled(chosen);
	m_turn_away->setEnabled(chosen);
}

bool fzn_devices_view::answer(bool let_in)
{
	int row = m_waiting->currentRow();
	if (row < 0 || row >= m_keys->waiting.size())
		return false;
	QString who = m_waiting->item(row)->text();
	if (fzn_rpc_device_answer(&m_rpc->c, (const uint8_t *)m_keys->waiting.at(row).constData(),
	                          let_in ? 1 : 0)
	    != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	refresh();
	m_status->setText(let_in ? tr("%1 is let in.").arg(who) : tr("%1 is turned away.").arg(who));
	return true;
}

bool fzn_devices_view::join(const QString &code) { return m_pair->join(code); }

bool fzn_devices_view::poll_join() { return m_pair->poll_join(); }

bool fzn_devices_view::can_scan() { return fzn_pair_view::can_scan(); }

bool fzn_devices_view::scan_frame(const QImage &frame) { return m_pair->scan_frame(frame); }

bool fzn_devices_view::scan_camera() { return m_pair->scan_camera(); }

void fzn_devices_view::stop_camera() { m_pair->stop_camera(); }

bool fzn_devices_view::camera_running() const { return m_pair->camera_running(); }

bool fzn_devices_view::scan_file(const QString &path) { return m_pair->scan_file(path); }

fzn_pair_view *fzn_devices_view::pair() const { return m_pair; }

QString fzn_devices_view::code() const { return m_code->toPlainText(); }

bool fzn_devices_view::code_drawn() const { return m_qr->has_code(); }

bool fzn_devices_view::confirm() const { return m_confirm->isChecked(); }

QStringList fzn_devices_view::waiting() const
{
	QStringList out;
	for (int i = 0; i < m_waiting->count(); i++)
		out << m_waiting->item(i)->text();
	return out;
}

QString fzn_devices_view::status() const { return m_status->text(); }
