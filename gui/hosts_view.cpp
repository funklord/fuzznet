/* This user's other hosts, as a widget: gui/hosts_view.h, sec 1124. */
#include "hosts_view.h"
#include "tab_as_read.h"
#include "words_button.h"
#include "compact.h"
#include "count_words.h"
#include "fill_table.h"
#include "size_words.h"
#include "answer_near.h"
#include "apart_view.h"
#include "ask_aside.h"
#include "clients_view.h"
#include "plain_label.h"
#include "power_view.h"
#include "phone_layout.h"
#include <qtkit/qtkit_flow_layout.h>
#include <qtkit/qtkit_field.h>
#include "ring_words.h"
#include <qtkit/qtkit_sheet.h>
#include <qtkit/qtkit_wrapping_check.h>
#include "keep_place.h"
#include "qr_view.h"
#include "staged_file.h"

#include "rpc_ask.h"

#include <QCheckBox>
#include <QByteArray>
#include <QDate>
#include <QDateTime>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QPlainTextEdit>
#include <QTextDocument>
#include <QPushButton>
#include <QResizeEvent>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>

#include <memory>

#include <errno.h>
#include <stdio.h>
#include <string.h>

static QString failed_words(const fzn_gui_rpc *r)
{
	return QString::fromUtf8(fzn_gui_rpc_silent(r));
}

fzn_hosts_view::fzn_hosts_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc)
{
	/* TOLD WHEN A HOST PINS THE LAYOUT, sec 1580. */
	fzn_phone_layout_watch(this);
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);

	m_table = new QTableWidget(0, 4, this);
	m_table->setHorizontalHeaderLabels({ tr("Host"), tr("Key"), tr("Reached at"), tr("Paired") });
	m_table->horizontalHeader()->setStretchLastSection(true);
	/* NO ROW NUMBERS, which say nothing and take a phone's room (sec 1705). */
	m_table->verticalHeader()->hide();
	/* EVERY COLUMN BUT THE LAST WHOLE: a short key was cut to
	 * "b0b000000..." at its default width with the row's room free
	 * (sec 1705's pass); the last takes the rest. */
	for (int c = 0; c < 3; c++)
		m_table->horizontalHeader()->setSectionResizeMode(c, QHeaderView::ResizeToContents);
	m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
	m_table->setSelectionMode(QAbstractItemView::SingleSelection);
	m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
	m_table->setAccessibleName(tr("Your other hosts"));
	/* THIS DEVICE'S NAME FIRST, sec 1714: what the others list it by. */
	m_name = new QLineEdit(this);
	m_name->setAccessibleName(tr("What this device is called"));
	m_rename = new QPushButton(tr("Rename"), this);
	m_address = new QLineEdit(this);
	m_address->setPlaceholderText(QStringLiteral("HOST:PORT"));
	m_address->setAccessibleName(tr("Where the chosen host is reached"));
	m_set = new QPushButton(tr("Set address"), this);
	/* OVER SSH, sec 1893: where nothing else gets through, by a machine this user has keys to. */
	m_ssh = new QLineEdit(this);
	m_ssh->setPlaceholderText(tr("Over ssh: jump host and host, or a host"));
	m_ssh->setAccessibleName(tr("Reach the chosen host over ssh, through a host you have keys to"));
	m_ssh->setInputMethodHints(Qt::ImhNoAutoUppercase | Qt::ImhNoPredictiveText);
	m_ssh_set = new QPushButton(tr("Reach over ssh"), this);
	m_refresh = new QPushButton(tr("Refresh"), this);
	m_backup_pass = new QLineEdit(this);
	m_backup_pass->setEchoMode(QLineEdit::Password);
	m_backup_pass->setPlaceholderText(tr("Passphrase"));
	m_backup_pass->setAccessibleName(tr("The backup's passphrase"));
	m_backup_again = new QLineEdit(this);
	m_backup_again->setEchoMode(QLineEdit::Password);
	m_backup_again->setPlaceholderText(tr("And again"));
	m_backup_again->setAccessibleName(tr("The passphrase again"));
	m_back_up = new QPushButton(tr("Back up to a file..."), this);
	m_restore = new QPushButton(tr("Restore from a file..."), this);
	/* SAID AT THE FIRST PRESS, and the way instead offered beside it (sec 2035). */
	m_restore_beside = fzn_plain_label(this);
	m_restore_beside->setWordWrap(true);
	m_restore_beside->hide();
	m_join_instead = new fzn_words_button(tr("Join this device instead"), this);
	m_join_instead->hide();
	m_hand_over = new fzn_words_button(tr("Hand over to the host chosen"), this);
	m_hand_over->setAccessibleName(tr("Hand everything of yours on this device to the host chosen, before this one is taken out"));
	m_hand_timer = new QTimer(this);
	m_hand_timer->setInterval(3000);
	m_backed_up = fzn_plain_label(this);
	m_backed_up->setWordWrap(true);
	m_spares = fzn_plain_label(this);
	m_spares->setWordWrap(true);
	m_spare_make = new QPushButton(tr("Make a spare..."), this);
	m_spare_text = new QPlainTextEdit(this);
	m_spare_text->setReadOnly(true);
	m_spare_text->setAccessibleName(tr("The spare to write down"));
	/* AS TALL AS THE SPARE, set when one is shown (fuzzypickles' window
	 * walk): four lines' height showed four of its five, the last cut. */
	m_spare_text->setLineWrapMode(QPlainTextEdit::NoWrap);
	m_spare_text->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
	m_spare_text->hide();
	m_spare_written = new QPushButton(tr("I have written it down"), this);
	m_spare_written->hide();
	m_spare_typed = new QLineEdit(this);
	m_spare_typed->setPlaceholderText(QStringLiteral("FZS1:..."));
	m_spare_typed->setAccessibleName(tr("A spare you wrote down"));
	m_spare_use = new QPushButton(tr("Use it"), this);
	/* AND PUT AWAY SOONER, once the device that is not yours is out (fuzzypickles, 20261223T1358Z). */
	m_spare_away = new QPushButton(tr("Put the spare away"), this);
	m_spare_away->hide();
	/* A SPARE NOBODY SAW, taken out, sec 2028. */
	m_spare_drop = new fzn_words_button(tr("Take out the spare nobody saw"), this);
	m_spare_drop->hide();
	/* RESET, sec 1215: the button stays off until this host's name is
	 * typed in full, so no slip of a finger reaches it. */
	m_reset_note = fzn_plain_label(this);
	m_reset_note->setWordWrap(true);
	m_reset_typed = new QLineEdit(this);
	m_reset_typed->setAccessibleName(tr("This host's name, typed to reset it"));
	m_reset = new QPushButton(tr("Reset this host"), this);
	m_reset->setEnabled(false);
	m_leave = new QPushButton(tr("Leave my hosts"), this);
	m_leave->setAccessibleDescription(tr("This host is taken out by another of your devices, and then reset"));
	m_leave->setEnabled(false);
	m_leave_timer = new QTimer(this);
	m_leave_timer->setInterval(700);
	m_make_admin = new QPushButton(tr("Make admin"), this);
	m_unlink = new QPushButton(tr("Unlink this host..."), this);
	m_ring = new QPushButton(tr("Make it ring"), this);
	m_ring->setAccessibleName(tr("Make the chosen host ring, to find it"));
	m_aside = new fzn_ask_aside(this, ask, ask_ctx);
	m_backup_work = new fzn_ask_aside(this, ask, ask_ctx);
	m_backup_looks = new fzn_ask_aside(this, ask, ask_ctx);
	m_backup_stops = new fzn_ask_aside(this, ask, ask_ctx);
	m_ring_timer = new QTimer(this);
	m_ring_timer->setInterval(1500);
	m_machine_own = new qtkit_wrapping_check(tr("It is its machine's own"), this);
	m_machine_own->setAccessibleName(tr("The host chosen is its machine's own, and no device of mine"));
	m_given = new QLineEdit(this);
	m_given->setReadOnly(true);
	m_given->setAccessibleName(tr("The chain to carry to that host"));
	m_given->setPlaceholderText(tr("A grant's chain shows here"));
	m_chain = new QLineEdit(this);
	m_chain->setAccessibleName(tr("A chain given to this host"));
	m_chain->setPlaceholderText(tr("h1 ... a chain given to this host"));
	m_apply = new QPushButton(tr("Apply"), this);
	m_held = fzn_plain_label(this);
	m_held->setWordWrap(true);
	m_held->setAccessibleName(tr("What this host holds"));
	m_granted = fzn_plain_label(this);
	m_granted->setWordWrap(true);
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);
	/* WHERE A LOST DEVICE IS DEALT WITH, said before anyone looks for it here. */
	m_lost = fzn_plain_label(this);
	m_lost->setWordWrap(true);
	set_governance_page(tr("Governance"));
	set_lost_page(tr("Machines"));
	set_join_page(tr("Devices"));

	/* ONE NO WAY IS KNOWN TO, sec 2218, said over the box that mends it. */
	m_unreached = fzn_plain_label(this);
	m_unreached->setWordWrap(true);
	m_unreached->hide();

	auto *where = new QHBoxLayout;
	where->addWidget(m_address, 1);
	where->addWidget(m_set);
	auto *over = new QHBoxLayout;
	over->addWidget(m_ssh, 1);
	over->addWidget(m_ssh_set);
	auto *again = new QHBoxLayout;
	again->addWidget(m_refresh);
	again->addWidget(m_ring);
	again->addStretch(1);
	auto *col = new QVBoxLayout(this);
	auto *name = new QHBoxLayout;
	name->addLayout(fzn_field_row(fzn_plain_sentence(tr("This device is called"), this), m_name), 1);
	name->addWidget(m_rename, 0, Qt::AlignBottom);
	col->addLayout(name);
	m_power = new fzn_power_view(ask, ask_ctx, this);
	m_power->hide();
	col->addWidget(m_power);
	col->addWidget(m_table, 1);
	col->addWidget(m_unreached);
	col->addLayout(where);
	col->addLayout(over);
	col->addLayout(again);
	col->addWidget(m_lost);
	/* THE WARNING BEFORE THE BUTTON: a backup is this host, to whoever
	 * holds it. */
	auto *backup_note = fzn_plain_label(tr("A backup is this device in one file: who you are, whom you know and "
	                                  "what is kept here. Keep it somewhere else, and remember its "
	                                  "passphrase: nobody can open it without, and anybody can with. "
	                                  "Restore it only when the device it is of is gone."),
	                               this);
	backup_note->setWordWrap(true);
	/* BACKING UP, RESETTING, AND TAKING A CHAIN GIVEN, under More choices
	 * (sec 1705's second pass): each done once in a device's life, two of
	 * them past undoing, they stood on the first screen above the acts on
	 * the host chosen -- as a desktop keeps recovery behind its settings
	 * rather than beside the device list. A chain set by the host, as a
	 * scanned code, opens them. */
	m_more = new qtkit_wrapping_check(tr("More choices"), this);
	m_choices = new QWidget(this);
	auto *parts = new QVBoxLayout(m_choices);
	fzn_no_margins(parts);
	/* A PART: its name, always there, and what is under it, there while it is
	 * the one open. */
	const auto part_of = [this, parts](const QString &name) {
		auto *button = new fzn_words_button(QString(), m_choices);
		auto *body = new QWidget(m_choices);
		auto *in = new QVBoxLayout(body);
		const int at = m_parts.size();

		fzn_no_margins(in);
		button->setCheckable(true);
		button->setAccessibleName(name);
		parts->addWidget(button, 0, Qt::AlignLeft);
		parts->addWidget(body);
		connect(button, &QPushButton::clicked, [this, at](bool on) { open_part(on ? at : -1); });
		m_parts << part{ button, body };
		return in;
	};
	auto *more = part_of(tr("Back up, restore, move"));
	more->addWidget(backup_note);
	more->addWidget(m_backed_up);
	auto *backup = new QHBoxLayout;
	backup->addWidget(m_backup_pass, 1);
	backup->addWidget(m_backup_again, 1);
	more->addLayout(backup);
	auto *backup_acts = new qtkit_flow_layout(nullptr, 0, -1, -1);
	backup_acts->addWidget(m_back_up);
	backup_acts->addWidget(m_restore);
	m_backup_stop = new QPushButton(tr("Stop"), this);
	m_backup_stop->setAccessibleName(tr("Stop the backup or the restore"));
	m_backup_stop->hide();
	backup_acts->addWidget(m_backup_stop);
	m_backup_timer = new QTimer(this);
	m_backup_timer->setInterval(1000);
	connect(m_backup_timer, &QTimer::timeout, [this]() { look_at_backup(); });
	connect(m_backup_stop, &QPushButton::clicked, [this]() { stop_backup(); });
	more->addLayout(backup_acts);
	more->addWidget(m_restore_beside);
	/* EACH ON A LINE OF ITS OWN: side by side they passed a cover screen's 320 px. */
	more->addWidget(m_join_instead, 0, Qt::AlignLeft);
	more->addWidget(m_hand_over, 0, Qt::AlignLeft);
	more = part_of(tr("A spare, on paper or in your head"));
	/* IT ONLY TAKES OUT (sec 1870), said where it is made: fuzzypickles met it with every device
	 * in charge lost and the spare in hand, and nothing had said so. */
	auto *spare_note = fzn_plain_label(tr("A spare is one more say in your devices, on paper. If one of them is stolen and "
	                                      "takes the others out, the spare counts with the device in your hand. It takes "
	                                      "devices out and puts none in charge: a backup is what brings one back. Keep it "
	                                      "away from them all: whoever reads it has that say."),
	                                   this);
	spare_note->setWordWrap(true);
	more->addWidget(spare_note);
	more->addWidget(m_spares);
	more->addWidget(m_spare_make, 0, Qt::AlignLeft);
	more->addWidget(m_spare_text);
	more->addWidget(m_spare_written);
	auto *spare_use = new QHBoxLayout;
	spare_use->addWidget(m_spare_typed, 1);
	spare_use->addWidget(m_spare_use);
	more->addLayout(spare_use);
	/* WHAT USE IT CAME TO, UNDER IT (fuzzypickles' window walk): the
	 * status line stood at the page's foot, below a phone's screen, as the
	 * acts under More choices are all one row of the view's column. */
	m_spare_said = fzn_plain_label(this);
	m_spare_said->setWordWrap(true);
	m_spare_said->setAccessibleName(tr("What the spare came to"));
	m_spare_said->hide();
	more->addWidget(m_spare_said);
	more->addWidget(m_spare_away, 0, Qt::AlignLeft);
	more->addWidget(m_spare_drop, 0, Qt::AlignLeft);
	/* THE SECRET, sec 1938: a spare in one's head, an hour to open. */
	auto *secret_note = fzn_plain_label(tr("A secret is a spare you keep in your head: three made-up words. Opening it takes "
	                                       "an hour of this device's work, so whoever guesses at it guesses slowly."),
	                                    this);
	secret_note->setWordWrap(true);
	more->addWidget(secret_note);
	m_secret_said = fzn_plain_label(this);
	m_secret_said->setWordWrap(true);
	m_secret_said->setTextInteractionFlags(Qt::TextSelectableByMouse);
	m_secret_said->hide();
	more->addWidget(m_secret_said);
	m_secret_make = new QPushButton(tr("Make a secret..."), this);
	m_secret_stop = new QPushButton(tr("Stop"), this);
	m_secret_stop->hide();
	auto *secret_acts = new QHBoxLayout;
	secret_acts->addWidget(m_secret_make);
	secret_acts->addWidget(m_secret_stop);
	secret_acts->addStretch(1);
	more->addLayout(secret_acts);
	m_secret_typed = new QLineEdit(this);
	m_secret_typed->setPlaceholderText(tr("three words"));
	m_secret_typed->setAccessibleName(tr("The secret's three words"));
	m_secret_typed->setEchoMode(QLineEdit::Password);
	m_secret_use = new QPushButton(tr("Open it"), this);
	auto *secret_use = new QHBoxLayout;
	secret_use->addWidget(m_secret_typed, 1);
	secret_use->addWidget(m_secret_use);
	more->addLayout(secret_use);
	/* HOW FAR, asked every two seconds while it works and not otherwise. */
	m_secret_timer = new QTimer(this);
	m_secret_timer->setInterval(2000);
	connect(m_secret_timer, &QTimer::timeout, [this]() {
		const unsigned acts = m_secret_acts;

		(void)m_aside->start([this, acts](fzn_gui_rpc *r) -> std::function<void()> {
			auto s = std::make_shared<fzn_rpc_secret_t>();
			const bool known = fzn_rpc_secret_state(&r->c, s.get()) == FZN_RPC_OK;

			return [this, acts, known, s]() {
				if (acts == m_secret_acts)
					show_secret(known, *s);
			};
		});
	});
	connect(m_secret_make, &QPushButton::clicked, [this]() { make_secret(); });
	connect(m_secret_use, &QPushButton::clicked, [this]() {
		if (use_secret(m_secret_typed->text()))
			m_secret_typed->clear();
	});
	connect(m_secret_typed, &QLineEdit::returnPressed, [this]() {
		if (use_secret(m_secret_typed->text()))
			m_secret_typed->clear();
	});
	connect(m_secret_stop, &QPushButton::clicked, [this]() {
		if (fzn_rpc_secret_stop(&m_rpc->c) != FZN_RPC_OK)
			say(failed_words(m_rpc));
		else
			m_secret_shown = m_secret_lost = false;
		read_secret();
	});
	more = part_of(tr("If a device is in other hands"));
	/* A PERSON'S BUTTON, sec 1931, beside the spare that lifts it. */
	auto *halt_note = fzn_plain_label(tr("If a device of yours is in other hands and you cannot take it out yet, halt everything: "
	                                     "nobody then has a say in who is in charge, on any device, until two of yours, or one and "
	                                     "the spare, take the lost one out."),
	                                  this);
	halt_note->setWordWrap(true);
	more->addWidget(halt_note);
	m_halted = fzn_plain_label(this);
	m_halted->setWordWrap(true);
	m_halted->hide();
	more->addWidget(m_halted);
	m_halt = new QPushButton(tr("Halt everything..."), this);
	m_unhalt = new QPushButton(tr("Take the halt back"), this);
	m_unhalt->hide();
	auto *halt_acts = new QHBoxLayout;
	halt_acts->addWidget(m_halt);
	halt_acts->addWidget(m_unhalt);
	halt_acts->addStretch(1);
	more->addLayout(halt_acts);
	connect(m_halt, &QPushButton::clicked, [this]() { halt(); });
	connect(m_unhalt, &QPushButton::clicked, [this]() { unhalt(); });
	/* TWO TO CHANGE WHO IS IN CHARGE, sec 1937: shown with three or more in charge, as with two a
	 * lost one would leave nobody able to change anything. */
	m_two_note = fzn_plain_label(tr("A change to who is in charge can take two of your devices, so that a device in other "
	                                "hands cannot put anybody in charge, or take anybody out, by itself."),
	                             this);
	m_two_note->setWordWrap(true);
	m_two_note->hide();
	more->addWidget(m_two_note);
	m_two = new qtkit_wrapping_check(tr("Take two devices"), this);
	m_two->hide();
	more->addWidget(m_two);
	connect(m_two, &QCheckBox::clicked, [this](bool on) { (void)set_two(on); });
	more = part_of(tr("Servers, no device of yours"));
	/* OR ONE THAT STAYS, and is said to be nobody's device (sec 1900). */
	auto *own_note = fzn_plain_label(tr("A server's host is no device of yours, though it is among your hosts. Say so of the host "
	                                    "chosen, and it is let nothing for being yours, only what the rules give its machine, "
	                                    "and nobody you know is told of it."), this);
	own_note->setWordWrap(true);
	more->addWidget(own_note);
	more->addWidget(m_machine_own);
	/* AND KEPT AS A FALLBACK, sec 1939: so that losing every device does not lose the estate. */
	m_fallback_note = fzn_plain_label(tr("Such a host can stand in if your devices are ever all lost: what it alone asks about "
	                                     "who is in charge takes effect a week later, and any device of yours refuses it "
	                                     "by answering in that week."),
	                                  this);
	m_fallback_note->setWordWrap(true);
	m_fallback_note->hide();
	more->addWidget(m_fallback_note);
	m_fallback = new qtkit_wrapping_check(tr("Let it stand in"), this);
	m_fallback->setAccessibleName(tr("Let the host chosen stand in if my devices are all lost"));
	m_fallback->hide();
	more->addWidget(m_fallback);
	connect(m_fallback, &QCheckBox::clicked, [this](bool on) { (void)set_fallback(on); });
	/* A SERVER THAT IS NO DEVICE OF ONE'S OWN, sec 1883: once in its life too. */
	m_apart = new fzn_apart_view(ask, ask_ctx, this);
	more->addWidget(m_apart);
	more = part_of(tr("Apps that use this device"));
	/* AND THE APPS THAT USE IT, sec 1928, each held here to its list. */
	m_clients = new fzn_clients_view(ask, ask_ctx, this);
	more->addWidget(m_clients);
	m_chain_part = m_parts.size();
	auto *given_here = part_of(tr("Authority given to this device"));
	more = part_of(tr("Reset this device"));
	more->addWidget(m_reset_note);
	auto *reset = new QHBoxLayout;
	reset->addWidget(m_reset_typed, 1);
	reset->addWidget(m_reset);
	more->addLayout(reset);
	auto *leave = new QHBoxLayout;
	leave->addStretch(1);
	leave->addWidget(m_leave);
	more->addLayout(leave);
	auto *grant = new QHBoxLayout;
	auto *grants = new qtkit_flow_layout(nullptr, 0, -1, -1);
	grants->addWidget(m_unlink);
	grants->addWidget(m_make_admin);
	grant->addLayout(grants);
	grant->addWidget(m_given, 1);
	col->addLayout(grant);
	/* THE CHAIN AS A CODE TOO (sec 1554), as fuzzypickles' window shows it:
	 * the other host's camera reads it where typing 200 characters fails. */
	m_chain_qr = new fzn_qr_view(this);
	m_chain_qr->setAccessibleName(tr("The chain as a code to scan"));
	m_chain_qr->hide();
	col->addWidget(m_chain_qr);
	auto *apply = new QHBoxLayout;
	apply->addWidget(m_chain, 1);
	apply->addWidget(m_apply);
	given_here->addLayout(apply);
	open_part(0);
	m_choices->hide();
	col->addWidget(m_more);
	col->addWidget(m_choices);
	connect(m_more, &QCheckBox::toggled, [this](bool on) {
		m_choices->setVisible(on);
		if (on) {
			(void)m_apart->refresh();
			(void)m_clients->refresh();
		}
	});
	col->addWidget(m_held);
	col->addWidget(m_granted);
	col->addWidget(m_status);

	connect(m_table, &QTableWidget::currentCellChanged,
	        [this](int r, int, int, int) { select(r); });
	/* A SCREEN READER CHOOSES TOO, sec 1423: its double tap only selects. */
	qtkit_choose_by_screen_reader(m_table, nullptr);
	connect(m_rename, &QPushButton::clicked, [this]() { rename(); });
	qtkit_enter_key(m_name, Qt::EnterKeyDone);
	connect(m_name, &QLineEdit::returnPressed, [this]() { rename(); });
	connect(m_set, &QPushButton::clicked, [this]() { set_address(); });
	connect(m_ssh_set, &QPushButton::clicked, [this]() { set_ssh(); });
	connect(m_refresh, &QPushButton::clicked, [this]() { refresh(); });
	connect(m_make_admin, &QPushButton::clicked, [this]() { make_admin(); });
	connect(m_unlink, &QPushButton::clicked, [this]() { unlink(); });
	/* WHAT ITS WORDS SAY, also where the ring ended since they were written. */
	connect(m_ring, &QPushButton::clicked, [this]() { (void)ring(m_ring->text() == tr("Make it ring")); });
	connect(m_ring_timer, &QTimer::timeout, [this]() { read_rings(); });
	/* A CLICK, not a toggle: setting it from what the node said must not write it back. */
	connect(m_machine_own, &QCheckBox::clicked, [this](bool on) { set_machine_own(on); });
	connect(m_apply, &QPushButton::clicked, [this]() { apply_chain(); });
	connect(m_back_up, &QPushButton::clicked, [this]() {
		/* THE PASSPHRASE FIRST, or a place is chosen for nothing. */
		if (!pass_ok(m_backup_pass->text(), m_backup_again->text()))
			return;
		const QString to = QFileDialog::getSaveFileName(
		        this, tr("Back up to"),
		        tr("backup-%1.fzb").arg(QDate::currentDate().toString(QStringLiteral("yyyy-MM-dd"))));
		if (!to.isEmpty())
			(void)back_up_to(to, m_backup_pass->text(), m_backup_again->text());
	});
	connect(m_restore, &QPushButton::clicked, [this]() {
		if (m_backup_pass->text().isEmpty()) {
			say(tr("Type the backup's passphrase first."));
			return;
		}
		if (!restore_pressed())
			return;
		const QString from = QFileDialog::getOpenFileName(this, tr("Restore from"));
		if (!from.isEmpty())
			(void)restore_from(from, m_backup_pass->text());
	});
	connect(m_join_instead, &QPushButton::clicked, [this]() {
		if (m_join_go)
			m_join_go();
	});
	connect(m_hand_over, &QPushButton::clicked, [this]() { hand_over(); });
	connect(m_hand_timer, &QTimer::timeout, [this]() { poll_hand_over(); });
	connect(m_spare_make, &QPushButton::clicked, [this]() { make_spare(); });
	connect(m_spare_written, &QPushButton::clicked, [this]() { spare_written(); });
	connect(m_spare_use, &QPushButton::clicked, [this]() {
		if (use_spare(m_spare_typed->text()))
			m_spare_typed->clear();
	});
	connect(m_spare_away, &QPushButton::clicked, [this]() { (void)put_spare_away(); });
	connect(m_spare_drop, &QPushButton::clicked, [this]() { (void)take_out_unseen_spare(); });
	connect(m_reset_typed, &QLineEdit::textChanged, [this](const QString &t) {
		m_reset->setEnabled(!m_reset_phrase.isEmpty() && t == m_reset_phrase);
		m_leave->setEnabled(m_reset->isEnabled() && !m_leaving);
	});
	connect(m_leave, &QPushButton::clicked, [this]() { leave_estate(); });
	connect(m_leave_timer, &QTimer::timeout, [this]() { look_at_leaving(); });
	connect(m_reset, &QPushButton::clicked, [this]() { reset_host(); });
	select(-1);
	/* AN ACT's ANSWER UNDER THE ACT, sec 1731. */
	fzn_answer_near(this, m_status);
	fzn_tab_as_read(this);
}

/* WHO THIS HOST IS, for its reset: the user's key, and the phrase to type
 * -- the host's own name, or its key's first 16 hex where it has none. */
void fzn_hosts_view::read_self()
{
	fzn_rpc_status_resp_t self;

	m_user_known = false;
	m_reset_phrase.clear();
	if (fzn_rpc_status(&m_rpc->c, &self) == FZN_RPC_OK && self.host_name_len) {
		memcpy(m_user, self.user_pubkey, sizeof(m_user));
		m_user_known = true;
		m_reset_phrase = QString::fromUtf8(self.host_name, (int)self.host_name_len);
	}
	m_reset_note->setText(
	        m_user_known
	                ? tr("Resetting wipes this host's keys and everything it holds, and stops it. It cannot "
	                     "be undone: back it up first. Your other devices go on listing it, unless it leaves "
	                     "them: then one of them is asked first whether it has everything that is here, and "
	                     "takes this host out. For either, type its name, %1, here.")
	                          .arg(m_reset_phrase)
	                : tr("Resetting this host is not offered while the node does not say who it is."));
	m_reset->setEnabled(m_user_known && m_reset_typed->text() == m_reset_phrase);
	m_leave->setEnabled(m_reset->isEnabled() && !m_leaving);
	/* ITS NAME AS SET, sec 1714 -- or, set nowhere, the plain one it goes
	 * by shown faint -- unless the person is typing a new one. */
	{
		fzn_rpc_config_get_resp_t own;

		memset(&own, 0, sizeof own);
		m_name->setPlaceholderText(m_reset_phrase);
		if (!m_name->isModified())
			m_name->setText(fzn_rpc_config_get(&m_rpc->c, "host.name", 9, &own) == FZN_RPC_OK && own.set_at
			                        ? QString::fromUtf8(own.value, (int)own.value_len)
			                        : QString());
	}
	/* WHAT IT HOLDS, sec 1505: held is not authorised -- "usable" is the
	 * word, as capability_view's -- and one that does not verify is said
	 * apart from one that was revoked where the node tells them apart. */
	{
		fzn_rpc_cap_list_resp_t caps;
		QStringList said;

		m_held->clear();
		if (fzn_rpc_cap_list(&m_rpc->c, &caps) != FZN_RPC_OK)
			return;
		for (size_t i = 0; i < caps.count; i++) {
			const fzn_rpc_cap_list_entry_t *e = &caps.entries[i];
			QString line = QString::fromUtf8(fzn_rpc_capability_type_name((uint8_t)e->type));
			line += e->revoked ? tr(" (revoked)") : e->valid ? tr(" (usable)") : tr(" (does not verify)");
			if (e->expires_at)
				line += tr(" until %1").arg(QDateTime::fromSecsSinceEpoch((qint64)e->expires_at)
				                                    .toString(QStringLiteral("yyyy-MM-dd")));
			said << line;
		}
		m_held->setText(said.isEmpty() ? tr("This host holds no capability.")
		                               : tr("This host holds: %1.").arg(said.join(QStringLiteral(", "))));
	}
}

QString fzn_hosts_view::held() const { return m_held->text(); }

QString fzn_hosts_view::unreached() const { return m_unreached->isHidden() ? QString() : m_unreached->text(); }

void fzn_hosts_view::set_name_text(const QString &name)
{
	m_name->setText(name);
	m_name->setModified(true);
}

QString fzn_hosts_view::name_text() const { return m_name->text(); }

QString fzn_hosts_view::name_hint() const { return m_name->placeholderText(); }

/* RENAMED, sec 1714: the setting the node keeps for this host, at most 32
 * bytes as its registry says; nothing typed clears it, so the device goes
 * by its plain name again. */
bool fzn_hosts_view::rename()
{
	const QByteArray name = m_name->text().trimmed().toUtf8();
	int rc;

	if (name.size() > 32) {
		say(tr("A device's name is at most 32 bytes; that one is %1.").arg(name.size()));
		return false;
	}
	rc = name.isEmpty() ? fzn_rpc_config_clear(&m_rpc->c, "host.name", 9)
	                    : fzn_rpc_config_set(&m_rpc->c, "host.name", 9, name.constData(), (size_t)name.size(),
	                                         nullptr, 0, nullptr);
	if (rc != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	m_name->setModified(false);
	read_self();
	say(name.isEmpty() ? tr("This device goes by its plain name, %1, again.").arg(m_reset_phrase)
	                   : tr("This device is called %1 now; your other devices list it so.")
	                             .arg(QString::fromUtf8(name)));
	return true;
}

void fzn_hosts_view::set_reset_text(const QString &typed) { m_reset_typed->setText(typed); }

QString fzn_hosts_view::reset_phrase() const { return m_reset_phrase; }

bool fzn_hosts_view::reset_host()
{
	fzn_rpc_identity_reset_resp_t out;

	if (!m_user_known || m_reset_typed->text() != m_reset_phrase) {
		say(m_user_known ? tr("Type this host's name, %1, to reset it.").arg(m_reset_phrase)
		                               : tr("The node did not say who this host is."));
		return false;
	}
	if (fzn_rpc_identity_reset(&m_rpc->c, m_user, &out) != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	m_reset_typed->clear();
	say(tr("This host was reset: %1 wiped, and its node has stopped.").arg(fzn_count_words(out.files, "file", "files")));
	return true;
}

/* HOW LEAVING ENDED, short of being out: said, and the button there again. */
void fzn_hosts_view::leave_over(const QString &words)
{
	m_leave_timer->stop();
	m_leaving = 0;
	m_leave->setText(m_leave_anyway ? tr("Leave without them") : tr("Leave my hosts"));
	m_leave->setEnabled(m_user_known && m_reset_typed->text() == m_reset_phrase);
	say(words);
}

bool fzn_hosts_view::leave_estate()
{
	if (m_leaving)
		return false;
	if (!m_user_known || m_reset_typed->text() != m_reset_phrase) {
		say(m_user_known ? tr("Type this host's name, %1, to have it leave.").arg(m_reset_phrase)
		                 : tr("The node did not say who this host is."));
		return false;
	}
	if ((m_leave_anyway ? fzn_rpc_apart_out(&m_rpc->c, 1) : fzn_rpc_apart_ask(&m_rpc->c, nullptr)) != FZN_RPC_OK) {
		/* ASKED FROM ELSEWHERE SINCE, or started again: what is lacking is asked anew. */
		m_leave_anyway = false;
		leave_over(failed_words(m_rpc));
		return false;
	}
	m_leaving = m_leave_anyway ? 2 : 1;
	m_leave_anyway = false;
	m_leave->setEnabled(false);
	m_leave_timer->start();
	say(m_leaving == 2 ? tr("Leaving...") : tr("Asking another of your devices what it has of here..."));
	return true;
}

void fzn_hosts_view::look_at_leaving()
{
	fzn_rpc_apart_t at;

	if (fzn_rpc_apart(&m_rpc->c, &at) != FZN_RPC_OK) {
		leave_over(m_leaving == 2 ? tr("The node stopped answering while this host was leaving: see on another of "
		                               "your devices whether it is out.")
		                          : failed_words(m_rpc));
		return;
	}
	switch (at.state) {
	case FZN_RPC_APART_ASKING:
		return;
	case FZN_RPC_APART_OUT:
		m_reset_typed->clear();
		leave_over(tr("This host has left your others. Everything on it is wiped, and its node stops."));
		return;
	case FZN_RPC_APART_ALL:
		if (m_leaving == 1) {
			if (fzn_rpc_apart_out(&m_rpc->c, 0) != FZN_RPC_OK) {
				leave_over(failed_words(m_rpc));
				return;
			}
			m_leaving = 2;
			say(tr("Your other device has everything that is here. Leaving..."));
			return;
		}
		break;
	case FZN_RPC_APART_LACKING: {
		QStringList kinds;

		for (size_t i = 0; i < at.kind_count; i++)
			kinds << QStringLiteral("%1 %2").arg((qulonglong)at.kinds[i].count).arg(QString::fromUtf8(at.kinds[i].what));
		m_leave_anyway = true;
		leave_over(tr("Nothing was done: this is only here -- %1. It goes over by itself in a while, but for "
		              "files, which you fetch there. Press again to leave without it: it is then gone for good.")
		                   .arg(kinds.join(QStringLiteral(", "))));
		return;
	}
	case FZN_RPC_APART_FAILED:
		leave_over(QString::fromUtf8(at.why));
		return;
	default:
		break;
	}
	leave_over(tr("The node was started again meanwhile: try once more."));
}

void fzn_hosts_view::set_governance_page(const QString &name) { m_governance = name; }

/* WHERE A LOST DEVICE IS MARKED (fuzzypickles' hosts walk, item 1): since
 * secs 1831 and 1868 the estate tree's "Lost or stolen..." works from any
 * of the person's devices at once, where a vote under governance needs a
 * device in charge, and more than one where two are -- whoever had just
 * been robbed was sent to the wrong page. */
void fzn_hosts_view::set_lost_page(const QString &name)
{
	m_lost->setText(tr("Lost a device? Mark it lost or stolen under %1, from any device of yours; nothing here ends "
	                   "its access.")
	                        .arg(name));
}

fzn_hosts_view::~fzn_hosts_view()
{
	delete m_aside;
	delete m_backup_work;
	delete m_backup_looks;
	delete m_backup_stops;
	delete m_rpc;
}

/* WHAT AN ACT CAME TO, said and told the host's log (sec 1553), as the
 * conversations list says it (sec 1508): a host that hides or replaces
 * this status line still hears it. */
void fzn_hosts_view::say(const QString &line)
{
	m_status->setText(line);
	if (m_log && !line.isEmpty())
		m_log(line);
}

void fzn_hosts_view::on_log(std::function<void(const QString &line)> log) { m_log = std::move(log); }

void fzn_hosts_view::on_capabilities_changed(std::function<void()> changed) { m_capabilities_changed = std::move(changed); }

/* HEARD WITHIN THESE SECONDS, one with no way to it is in touch by its own asking: two rounds. */
#define UNREACHED_S 120

bool fzn_hosts_view::refresh()
{
	auto *hosts = new fzn_gui_siblings;
	size_t i;
	fzn_keep_answer answer(m_status);

	(void)m_power->refresh();
	m_power->setVisible(m_power->count() != 0);
	if (fzn_gui_sibling_list(&m_rpc->c, hosts) != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		fzn_keep_answer::said(m_status);
		delete hosts;
		return m_rpc->c.answered;
	}
	/* THE PERSON'S PLACE AND THEIR LAST ANSWER, kept across the refill
	 * (sec 1225). */
	fzn_keep_place place(m_table, 1);
	/* IN PLACE AND STILL, sec 2355: made anew, 300 hosts held the window seven seconds. */
	fzn_table_still still(m_table->horizontalHeader());
	m_table->setRowCount((int)hosts->count);
	m_row_keys.clear();
	m_row_unlinked.clear();
	QStringList unreached;
	for (i = 0; i < hosts->count; i++) {
		const fzn_rpc_sibling_entry_t *h = &hosts->entries[i];
		/* BY THE NAME IT HAD, as the estate tree does: one marked lost is nameless here, what it
		 * set being undone, at the moment it must be told apart (sec 2198). */
		const QString key = QString::fromLatin1(QByteArray((const char *)h->host_pubkey, 32).toHex());
		QString name = QString::fromUtf8(h->name, (int)h->name_len);
		if (!name.isEmpty() && name != key.left(16))
			m_names.insert(key, name);
		else if (h->out)
			name = m_names.value(key, name);
		(void)fzn_fill_cell(m_table, (int)i, 0, name);
		(void)fzn_fill_cell(m_table, (int)i, 1, key.left(16));
		(void)fzn_fill_cell(m_table, (int)i, 2, h->address_len ? QString::fromUtf8(h->address, (int)h->address_len) : tr("not known"));
		/* AS THE NODE JUDGED IT at this listing: a pairing either way, or
		 * unlinked here (sec 1595), which sends it nothing whatever pairs. */
		(void)fzn_fill_cell(m_table, (int)i, 3, h->out        ? tr("taken out or lost")
		                                        : h->unlinked ? tr("unlinked")
		                                        : h->valid    ? tr("yes")
		                                                      : tr("no"));
		m_row_keys << key;
		m_row_unlinked << (h->unlinked != 0);
		/* NO WAY TO IT, and not one that only asks and did lately (sec 2218): restored on
		 * another phone, a device was not met by its tablet, and nothing said so. */
		if (!h->address_len && h->valid && !h->out && !h->unlinked && (h->heard_s < 0 || h->heard_s > UNREACHED_S))
			unreached << (name.isEmpty() ? key.left(8) : name);
	}
	m_unreached->setText(unreached.isEmpty()
	                             ? QString()
	                             : tr("This device does not know where to find %1, so nothing goes between them until it gets in "
	                                  "touch. To mend that now, choose it above, type its address and press \"%2\".")
	                                       .arg(fzn_first_names(unreached, 5), m_set->text()));
	m_unreached->setVisible(!unreached.isEmpty());
	still.go();
	say(hosts->count ? QString() : tr("This user has no other host yet."));
	read_backed_up();
	read_spares();
	read_halt();
	read_secret();
	/* EVERY AUTHORITY THIS HOST HAS ISSUED, sec 1542: each capability, to
	 * whom -- named as one of this user's hosts where it is one -- until
	 * when, and revoked as far as this host has heard. Admin alone, and a
	 * read that failed shown as none issued, was what fuzzypickles' audit
	 * had over ours (inbox 20261127T0950Z). */
	{
		auto *issued = new fzn_rpc_cap_granted_resp_t;
		const qint64 now = QDateTime::currentSecsSinceEpoch();
		size_t g, k;

		m_granted_said.clear();
		if (fzn_rpc_cap_granted(&m_rpc->c, issued) != FZN_RPC_OK) {
			m_granted->setText(tr("What this host has granted could not be read: %1").arg(failed_words(m_rpc)));
		} else {
			for (g = 0; g < issued->count; g++) {
				const fzn_rpc_cap_granted_entry_t *e = &issued->entries[g];
				QString who = QString::fromLatin1(QByteArray((const char *)e->grantee_pubkey, 8).toHex());
				QString line;

				for (k = 0; k < hosts->count; k++)
					if (!memcmp(hosts->entries[k].host_pubkey, e->grantee_pubkey, 32))
						who = QString::fromUtf8(hosts->entries[k].name, (int)hosts->entries[k].name_len);
				line = tr("%1 to %2").arg(QString::fromUtf8(fzn_rpc_capability_type_name((uint8_t)e->type)), who);
				if (e->expires_at == FZN_RPC_CAP_NO_EXPIRY)
					line += tr(", never lapsing");
				else
					line += ((qint64)e->expires_at <= now ? tr(", lapsed %1") : tr(", until %1"))
					                .arg(QDateTime::fromSecsSinceEpoch((qint64)e->expires_at)
					                             .toString(QStringLiteral("yyyy-MM-dd HH:mm")));
				if (e->revoked)
					line += tr(", revoked as far as this host has heard");
				m_granted_said << line;
			}
			m_granted->setText(m_granted_said.isEmpty() ? tr("This host has granted no authority.")
			                                            : tr("Granted: %1.").arg(fzn_first_names(m_granted_said, 8, QStringLiteral("; "))));
		}
		delete issued;
	}
	delete hosts;
	read_self();
	select(place.restore());
	answer.restore();
	return true;
}

void fzn_hosts_view::select(int row)
{
	bool chosen = row >= 0 && row < m_table->rowCount();
	if (chosen && m_table->currentRow() != row)
		m_table->setCurrentCell(row, 0);
	/* NOTHING CHOSEN CLEARS THE ROW TOO: an act reads the current row, and a
	 * refresh no longer clears it (sec 1225). */
	if (!chosen && m_table->currentRow() >= 0)
		m_table->setCurrentCell(-1, -1);
	/* FILLED WHEN THE CHOICE CHANGES, not when a refresh restores it
	 * (sec 1515): a host polls, and refilling wiped what was being typed. */
	if (chosen) {
		const QString host = m_table->item(row, 0)->text() + QLatin1Char('\x1f') + m_table->item(row, 1)->text();
		QString at = m_table->item(row, 2)->text();
		if (host != m_address_for) {
			char jump[128], far[128];
			const QByteArray key = QByteArray::fromHex(row < m_row_keys.size() ? m_row_keys[row].toLatin1() : QByteArray());

			m_address->setText(at == tr("not known") ? QString() : at);
			m_ssh->clear();
			if (key.size() == 32 && fzn_rpc_ssh_way(&m_rpc->c, (const uint8_t *)key.constData(), jump, far) == FZN_RPC_OK && far[0])
				m_ssh->setText(jump[0] ? QStringLiteral("%1 %2").arg(QString::fromUtf8(jump), QString::fromUtf8(far)) : QString::fromUtf8(far));
		}
		m_address_for = host;
	} else
		m_address_for.clear();
	m_set->setEnabled(chosen);
	m_ssh_set->setEnabled(chosen);
	m_make_admin->setEnabled(chosen);
	/* A PRESS ARMED FOR ONE HOST IS NOT FOR ANOTHER, sec 1595. */
	if (m_unlink_armed != row)
		m_unlink_armed = -1;
	const bool unlinked = chosen && row < m_row_unlinked.size() && m_row_unlinked[row];
	m_unlink->setEnabled(chosen && row < m_row_keys.size());
	m_unlink->setText(unlinked ? tr("Link this host again")
	                  : m_unlink_armed >= 0 ? tr("Yes, unlink it")
	                                        : tr("Unlink this host..."));
	m_unlink->setAccessibleName(m_unlink->text());
	m_ring->setEnabled(!chosen_key().isEmpty());
	m_ring->setText(rings() ? tr("Stop it ringing") : tr("Make it ring"));
	int own = 0;
	if (chosen && row < m_row_keys.size() && !m_row_keys[row].isEmpty())
		(void)fzn_rpc_host_machine_own(&m_rpc->c, (const uint8_t *)QByteArray::fromHex(m_row_keys[row].toLatin1()).constData(), &own);
	m_machine_own->setEnabled(chosen && row < m_row_keys.size());
	m_machine_own->setChecked(own != 0);
	read_fallback(chosen ? row : -1, own != 0);
}

/* WHETHER THE HOST CHOSEN IS IN CHARGE AS A FALLBACK, offered only for a machine's own. */
void fzn_hosts_view::read_fallback(int row, bool own)
{
	const bool offered = own && row >= 0 && row < m_row_keys.size() && !m_row_keys[row].isEmpty();
	bool is = false;

	if (offered) {
		auto *roots = new fzn_rpc_roots_t;

		if (fzn_rpc_roots(&m_rpc->c, roots) == FZN_RPC_OK)
			for (size_t i = 0; i < roots->count && !is; i++)
				is = roots->root[i].fallback && m_row_keys[row] == QString::fromLatin1(roots->root[i].key);
		delete roots;
	}
	m_fallback->setVisible(offered);
	m_fallback_note->setVisible(offered);
	m_fallback->setChecked(is);
}

bool fzn_hosts_view::fallback_shown() const { return !m_fallback->isHidden(); }
bool fzn_hosts_view::fallback_checked() const { return m_fallback->isChecked(); }

bool fzn_hosts_view::set_fallback(bool on)
{
	const int row = m_table->currentRow();

	if (row < 0 || row >= m_row_keys.size() || m_row_keys[row].size() != 64)
		return false;
	const QString name = m_table->item(row, 0)->text();
	const QByteArray hex = m_row_keys[row].toLatin1();
	size_t wants = 0;
	const int rc = on ? fzn_rpc_fallback_add(&m_rpc->c, hex.constData())
	                  : fzn_rpc_root_remove_wants(&m_rpc->c, hex.constData(), 64u, &wants);

	if (rc != FZN_RPC_OK) {
		/* PUT BACK as it stands, and why. */
		m_fallback->setChecked(!on);
		say(failed_words(m_rpc));
		return false;
	}
	/* SIGNED, AND IN CHARGE STILL, sec 2026: it answered ok, and was said to stand in for nobody. */
	if (!on && wants) {
		m_fallback->setChecked(true);
		say(tr("Your vote is in, but %1 stands in until %n more of your devices in charge take it out too. Each is told "
		       "as it hears of this; take it out there as well.",
		       nullptr, (int)wants)
		            .arg(name));
		return true;
	}
	m_fallback->setChecked(on);
	say(on ? tr("%1 stands in if your devices are all lost: what it alone asks waits a week, and your devices are told.").arg(name)
	       : tr("%1 stands in for nobody now.").arg(name));
	return true;
}

bool fzn_hosts_view::machine_own() const { return m_machine_own->isChecked(); }

bool fzn_hosts_view::set_machine_own(bool own)
{
	const int row = m_table->currentRow();

	if (row < 0 || row >= m_row_keys.size())
		return false;
	const QString name = m_table->item(row, 0)->text();
	const QByteArray key = QByteArray::fromHex(m_row_keys[row].toLatin1());

	if (fzn_rpc_host_machine_own_set(&m_rpc->c, (const uint8_t *)key.constData(), own ? 1 : 0) != FZN_RPC_OK) {
		/* PUT BACK as it stands, and why. */
		m_machine_own->setChecked(!own);
		say(failed_words(m_rpc));
		return false;
	}
	m_machine_own->setChecked(own);
	say(own ? tr("%1 is its machine's own now: your other hosts let it what the rules give that machine, and nothing "
	             "for being yours.").arg(name)
	        : tr("%1 is a device of yours again.").arg(name));
	return true;
}

/* THE KEY OF THE HOST CHOSEN, 64 hex digits; empty for none. */
QString fzn_hosts_view::chosen_key() const
{
	const int row = m_table->currentRow();

	return row >= 0 && row < m_row_keys.size() && m_row_keys[row].size() == 64 ? m_row_keys[row] : QString();
}

bool fzn_hosts_view::rings() const { return m_ringing.contains(chosen_key()); }

bool fzn_hosts_view::ring(bool on)
{
	const QString key = chosen_key();
	fzn_rpc_ring_t now;

	if (key.isEmpty())
		return false;
	m_ring_acts++;
	const QString name = m_table->item(m_table->currentRow(), 0)->text();
	const QByteArray hex = key.toLatin1();
	if ((on ? fzn_rpc_ring_start(&m_rpc->c, hex.constData(), &now) : fzn_rpc_ring_stop(&m_rpc->c, hex.constData())) != FZN_RPC_OK) {
		say((on ? tr("%1 was not asked to ring: %2") : tr("%1 may still ring: %2")).arg(name, failed_words(m_rpc)));
		return false;
	}
	/* TOLD TO STOP, it is read no more: what it was told is what is said. */
	m_ringing.removeAll(key);
	if (on) {
		m_ringing.append(key);
		m_ring_timer->start();
	}
	select(m_table->currentRow());
	say(tr("%1: %2").arg(name, on ? fzn_ring_words(now) : tr("It is told to ring no more.")));
	return true;
}

/* HOW THOSE ASKED FROM HERE STAND: said of the one chosen where it changed. */
void fzn_hosts_view::read_rings()
{
	if (m_ringing.isEmpty()) {
		m_ring_timer->stop();
		return;
	}
	const unsigned acts = m_ring_acts;
	(void)m_aside->start([this, acts](fzn_gui_rpc *r) -> std::function<void()> {
		QList<fzn_rpc_ring_t> seen;

		if (fzn_rpc_ring_list(&r->c, [](void *ctx, const fzn_rpc_ring_t *one) { static_cast<QList<fzn_rpc_ring_t> *>(ctx)->append(*one); }, &seen)
		    != FZN_RPC_OK)
			return nullptr;
		return [this, acts, seen]() {
			QStringList left = m_ringing;

			/* MADE TO RING, OR TO STOP, since this was asked: the next reading says it. */
			if (acts != m_ring_acts)
				return;
			for (const fzn_rpc_ring_t &one : seen) {
				const QString key = QString::fromLatin1(one.key).toLower();

				if (one.here || !left.removeAll(key))
					continue;
				if (one.state >= FZN_RPC_RING_ENDED)
					m_ringing.removeAll(key);
				const int row = m_row_keys.indexOf(key);
				const QString words = row < 0 ? QString() : tr("%1: %2").arg(m_table->item(row, 0)->text(), fzn_ring_words(one));

				if (key == chosen_key() && !words.isEmpty() && words != m_status->text())
					say(words);
			}
			/* ONE THE NODE NAMES NO MORE is asked no more. */
			for (const QString &gone : std::as_const(left))
				m_ringing.removeAll(gone);
			m_ring->setText(rings() ? tr("Stop it ringing") : tr("Make it ring"));
			if (m_ringing.isEmpty())
				m_ring_timer->stop();
		};
	});
}

bool fzn_hosts_view::reading() const { return m_aside->busy(); }
void fzn_hosts_view::ask_from_threads(bool safe)
{
	m_aside->ask_from_threads(safe);
	m_backup_work->ask_from_threads(safe);
	m_backup_looks->ask_from_threads(safe);
	m_backup_stops->ask_from_threads(safe);
}

void fzn_hosts_view::answer_binary(int (*answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap,
                                                 size_t *reply_len),
                                   void *ctx)
{
	m_rpc->c.binary_answer = answer;
	m_rpc->c.binary_ctx = ctx;
}

QString fzn_hosts_view::unlink_text() const { return m_unlink->text(); }

bool fzn_hosts_view::unlink()
{
	const int row = m_table->currentRow();

	if (row < 0 || row >= m_table->rowCount() || row >= m_row_keys.size())
		return false;
	const QString name = m_table->item(row, 0)->text();
	const QByteArray key = QByteArray::fromHex(m_row_keys[row].toLatin1());

	if (m_row_unlinked[row]) {
		if (fzn_rpc_host_relink_estate(&m_rpc->c, (const uint8_t *)key.constData()) != FZN_RPC_OK) {
			say(failed_words(m_rpc));
			return false;
		}
		refresh();
		say(tr("%1 is linked again: your hosts send to it from their next round.").arg(name));
		return true;
	}
	/* THE FIRST PRESS SAYS WHAT IT IS NOT. */
	if (m_unlink_armed != row) {
		m_unlink_armed = row;
		select(row);
		const size_t alone = fzn_rpc_library_sole_of(&m_rpc->c, (const uint8_t *)key.constData());
		/* EVERY HOST OF THE USER'S, sec 1606: the unlink a person is
		 * offered travels the estate; the one here only is the node's. */
		say(tr("Unlinking %1 stops all your hosts sending it anything. It does not revoke it: it "
		       "can still ask for what its grants allow. To end its access, vote to revoke it "
		       "under %2. Press again to unlink.")
		            .arg(name, m_governance)
		    /* WHAT ONLY IT HAS, sec 2215. */
		    + (alone ? QLatin1Char(' ') + tr("It alone has %1 of your library: get them on another device first.")
		                                             .arg(fzn_count_words((long long)alone, "file", "files"))
		             : QString()));
		return false;
	}
	m_unlink_armed = -1;
	if (fzn_rpc_host_unlink_estate(&m_rpc->c, (const uint8_t *)key.constData()) != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		select(row);
		return false;
	}
	refresh();
	say(tr("%1 is unlinked: your hosts send it nothing more, each from when it hears. It is not "
	       "revoked.").arg(name));
	return true;
}

void fzn_hosts_view::set_address_text(const QString &address) { m_address->setText(address); }

bool fzn_hosts_view::set_address()
{
	int row = m_table->currentRow();
	/* BY ITS KEY: two may bear one name. */
	const QByteArray key = QByteArray::fromHex(chosen_key().toLatin1());

	if (row < 0 || row >= m_table->rowCount() || key.size() != 32)
		return false;
	QByteArray name = m_table->item(row, 0)->text().toUtf8();
	QByteArray at = m_address->text().trimmed().toUtf8();
	if (fzn_rpc_host_set_address(&m_rpc->c, (const uint8_t *)key.constData(), at.constData(), (size_t)at.size())
	    != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	refresh();
	say(tr("%1 is reached at %2 now.").arg(QString::fromUtf8(name), QString::fromUtf8(at)));
	return true;
}

void fzn_hosts_view::set_ssh_text(const QString &way) { m_ssh->setText(way); }

QString fzn_hosts_view::ssh_text() const { return m_ssh->text(); }

bool fzn_hosts_view::set_ssh()
{
	const int row = m_table->currentRow();
	const QStringList words = m_ssh->text().simplified().split(QLatin1Char(' '), Qt::SkipEmptyParts);

	if (row < 0 || row >= m_row_keys.size() || words.size() > 2) {
		say(tr("Say a host to go through ssh to, with the host to jump through first if there is one."));
		return false;
	}
	const QByteArray key = QByteArray::fromHex(m_row_keys[row].toLatin1()), name = m_table->item(row, 0)->text().toUtf8();
	const QByteArray jump = words.size() == 2 ? words[0].toUtf8() : QByteArray(), far = words.isEmpty() ? QByteArray() : words.last().toUtf8();

	if (fzn_rpc_ssh_way_set(&m_rpc->c, (const uint8_t *)key.constData(), jump.constData(), far.constData()) != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	say(far.isEmpty() ? tr("%1 is reached as it says again, not over ssh.").arg(QString::fromUtf8(name))
	    : jump.isEmpty() ? tr("%1 is reached over ssh to %2.").arg(QString::fromUtf8(name), QString::fromUtf8(far))
	                     : tr("%1 is reached over ssh to %2, through %3.").arg(QString::fromUtf8(name), QString::fromUtf8(far),
	                                                                             QString::fromUtf8(jump)));
	return true;
}

bool fzn_hosts_view::back_up(const QString &dir)
{
	QByteArray at = dir.trimmed().toUtf8();
	fzn_rpc_identity_backup_resp_t out;

	if (at.isEmpty()) {
		say(tr("Say which empty directory to back up into."));
		return false;
	}
	if (fzn_rpc_identity_backup(&m_rpc->c, at.constData(), (size_t)at.size(), &out) != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	say(tr("Backed up: %1, %2, in %3.")
	                          .arg(fzn_count_words(out.files, "file", "files"))
	                          .arg(fzn_size_words(out.bytes))
	                          .arg(QString::fromUtf8(at)));
	return true;
}

/* WHAT GUARDS THE FILE WHEREVER IT GOES: whoever finds it may guess for as long
 * as they like, so a short one is refused rather than advised against. */
bool fzn_hosts_view::pass_ok(const QString &pass, const QString &again)
{
	if (pass.size() < 10)
		say(tr("A passphrase of 10 characters or more, please: whoever finds the file can go on guessing. "
		       "Four words do well."));
	else if (pass != again)
		say(tr("The two passphrases differ."));
	else
		return true;
	return false;
}

/* ---- made and restored off the window's thread, sec 2192 ----------------- */

bool fzn_hosts_view::backup_under_way() const { return m_backup_at == UNDER_WAY; }

bool fzn_hosts_view::backup_done() const { return m_backup_at == DONE; }

/* HOW FAR, asked each second while it goes on; then what it came to. */
void fzn_hosts_view::backup_at(backup_state at, const QString &words)
{
	const bool on = at == UNDER_WAY;

	m_backup_at = at;
	/* KEPT UNTIL IT IS DONE: one that failed is tried again with the same. */
	if (at == DONE) {
		m_backup_pass->clear();
		m_backup_again->clear();
	}
	m_back_up->setEnabled(!on);
	m_restore->setEnabled(!on);
	m_backup_stop->setVisible(on);
	m_backup_stop->setEnabled(on);
	if (on)
		m_backup_timer->start();
	else if (!m_restored_over.size())
		m_backup_timer->stop();
	say(words);
}

bool fzn_hosts_view::backup_begun(const fzn_ask_aside::work_fn &work, const QString &words)
{
	if (m_backup_at == UNDER_WAY) {
		say(tr("A backup or a restore is under way here already."));
		return false;
	}
	if (!m_backup_work->start([this, work](fzn_gui_rpc *rpc) -> std::function<void()> {
		    try {
			    return work(rpc);
		    } catch (...) {
			    return [this]() { backup_at(FAILED, tr("It ended before it was done. Try again.")); };
		    }
	    })) {
		say(tr("It could not be begun. Try again."));
		return false;
	}
	m_restored_over.clear();
	backup_at(UNDER_WAY, words);
	return true;
}

void fzn_hosts_view::look_at_backup()
{
	const QByteArray over = m_restored_over;

	(void)m_backup_looks->start(
	        [this, over](fzn_gui_rpc *rpc) -> std::function<void()> {
		        /* RESTORED: whether it answers as the device it is now. */
		        if (!over.isEmpty()) {
			        uint8_t host[32], user[32];
			        const bool here = fzn_rpc_identity(&rpc->c, host, user) == FZN_RPC_OK
			                          && memcmp(host, over.constData(), sizeof host) != 0;
			        return [this, here]() {
				        if (!here || m_restored_over.isEmpty())
					        return;
				        m_restored_over.clear();
				        m_backup_timer->stop();
				        refresh();
				        say(tr("Restored. This device answers again, as the one the backup was of."));
			        };
		        }
		        fzn_rpc_job_t job;
		        memset(&job, 0, sizeof job);
		        (void)fzn_rpc_jobs(
		                &rpc->c, nullptr,
		                [](void *ctx, const fzn_rpc_job_t *j) {
			                if (strcmp(j->kind, "backing-up") != 0 && strcmp(j->kind, "restoring") != 0)
				                return 1;
			                *static_cast<fzn_rpc_job_t *>(ctx) = *j;
			                return 0;
		                },
		                &job);
		        return [this, job]() {
			        if (m_backup_at != UNDER_WAY || !job.total)
				        return;
			        const int per = (int)(qMin(job.done, job.total) * 100u / job.total);
			        m_status->setText(!strcmp(job.kind, "backing-up") ? tr("Backing up: %1%.").arg(per)
			                                                          : tr("Restoring: %1%.").arg(per));
		        };
	        });
}

void fzn_hosts_view::stop_backup()
{
	if (m_backup_at != UNDER_WAY)
		return;
	/* THE NODE'S OWN CALL then answers that it was stopped. */
	m_backup_stop->setEnabled(false);
	(void)m_backup_stops->start(
	        [this](fzn_gui_rpc *rpc) -> std::function<void()> {
		        if (fzn_rpc_backup_not_kept(&rpc->c) == FZN_RPC_OK)
			        return nullptr;
		        const QString why = failed_words(rpc);
		        return [this, why]() {
			        m_backup_stop->setEnabled(m_backup_at == UNDER_WAY);
			        say(why);
		        };
	        });
}

bool fzn_hosts_view::back_up_to(const QString &path, const QString &pass, const QString &again)
{
	if (!pass_ok(pass, again) || path.isEmpty())
		return false;
	const QByteArray secret = pass.toUtf8();
	return backup_begun(
	        [this, path, secret](fzn_gui_rpc *rpc) -> std::function<void()> {
		        size_t files = 0;
		        uint64_t bytes = 0;
		        QString why;
		        const auto ended = [this](bool done, const QString &words) {
			        return [this, done, words]() {
				        read_backed_up();
				        backup_at(done ? DONE : FAILED, words);
			        };
		        };
		        /* BY WAY OF A NAME OF ITS OWN, on every system: the node goes over no file,
		         * and the person was asked already whether this one may be. BESIDE IT where
		         * it is a path, so the disk need not have room for it twice; a picker's
		         * place takes a copy. */
		        const bool picked = fzn_picked_uri(path);
		        QTemporaryFile room(picked ? fzn_staged_template("backup")
		                                   : QFileInfo(path).absolutePath() + QStringLiteral("/.backup-XXXXXX"));
		        if (!room.open())
			        return ended(false, tr("There is no room for the backup: %1").arg(room.errorString()));
		        const QString staged = room.fileName() + QStringLiteral(".fzb");
		        const QByteArray at = staged.toUtf8();
		        if (fzn_rpc_backup_make(&rpc->c, at.constData(), (size_t)at.size(), secret.constData(),
		                                (size_t)secret.size(), &files, &bytes)
		            != FZN_RPC_OK)
			        return ended(false, failed_words(rpc));
		        if (picked) {
			        QFile from(staged), to(path);
			        if (!from.open(QIODevice::ReadOnly) || !fzn_open_picked(to, QIODevice::WriteOnly | QIODevice::Truncate)
			            || !fzn_copy_whole(from, to) || !to.flush())
				        why = to.errorString();
			        to.close();
			        from.close();
		        } else {
			        QFile whole(staged);
			        (void)whole.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
#ifdef Q_OS_WIN
			        (void)QFile::remove(path); /* no rename goes over one there */
#endif
			        if (::rename(QFile::encodeName(staged).constData(), QFile::encodeName(path).constData()) != 0)
				        why = qt_error_string(errno);
		        }
		        if (!why.isNull()) {
			        /* NOT WHERE IT WAS ASKED FOR, so not one the person has. */
			        (void)QFile::remove(staged);
			        (void)fzn_rpc_backup_not_kept(&rpc->c);
			        return ended(false, tr("The backup was made and could not be put there: %1").arg(why));
		        }
		        (void)QFile::remove(staged);
		        return ended(true, tr("Backed up, %1. Keep the file somewhere other than this device.")
		                                   .arg(fzn_size_words(bytes)));
	        },
	        tr("Backing up. You can go on using this device."));
}

bool fzn_hosts_view::restore_from(const QString &path, const QString &pass)
{
	const QByteArray secret = pass.toUtf8();

	return backup_begun(
	        [this, path, secret](fzn_gui_rpc *rpc) -> std::function<void()> {
		        QTemporaryFile staged(fzn_staged_template("restore"));
		        uint8_t host[32] = { 0 }, user[32];
		        uint64_t made = 0;
		        QString from = path;
		        const auto failed = [this](const QString &words) {
			        return [this, words]() { backup_at(FAILED, words); };
		        };

		        if (fzn_picked_uri(path)) {
			        QFile picked(path);
			        if (!fzn_open_picked(picked, QIODevice::ReadOnly))
				        return failed(tr("The file could not be read: %1").arg(picked.errorString()));
			        /* A COPY ON THIS DEVICE, as only this app opens what a picker gives. */
			        if (!staged.open() || !fzn_copy_whole(picked, staged) || !staged.flush())
				        return failed(tr("The file could not be read: %1")
				                              .arg(staged.error() != QFileDevice::NoError ? staged.errorString()
				                                                                          : picked.errorString()));
			        from = staged.fileName();
		        }
		        (void)fzn_rpc_identity(&rpc->c, host, user);
		        const QByteArray at = from.toUtf8(), over(reinterpret_cast<const char *>(host), sizeof host);
		        if (fzn_rpc_backup_restore_made(&rpc->c, at.constData(), (size_t)at.size(), secret.constData(),
		                                        (size_t)secret.size(), &made)
		            != FZN_RPC_OK)
			        return failed(failed_words(rpc));
		        return [this, made, over]() { restored(made, over); };
	        },
	        tr("Restoring. Do not use this device for anything else until it is done."));
}

/* WHAT IS NOT IN IT, with the day it was made, as nothing on the device shows that anything is
 * missing; the way out where the old one may still run; and that it is starting. */
void fzn_hosts_view::restored(uint64_t made, const QByteArray &over)
{
	QString words;

	if (made)
		words = tr("This device is as it was on %1. What was written, received or changed after that is not in the backup. "
		           "Another device of yours gives back what it holds of that. With no other device, the lines between you and "
		           "your friends since then are not shown here, because the backup was made before them. They are not lost: "
		           "your friends still have them, and this device does not fetch them from there. Anybody you added since is "
		           "not here either: they show up in Contacts as asking, once their devices have missed you for a while.")
		                .arg(QLocale().toString(QDateTime::fromSecsSinceEpoch((qint64)made), QLocale::ShortFormat))
		        + QStringLiteral("\n\n")
		        + tr("A device of yours that joined since then finds this one by itself, within a few minutes of being on. Look "
		             "through your devices after that: one that you took out since, lost or stolen, may be among them again. "
		             "Take it out again.")
		        + QStringLiteral("\n\n");
	m_restore_beside->setText(
	        words
	        + tr("If the device the backup was of may still run, it runs as you too. Make a code here and join another "
	             "device by it, put that one in charge, choose it above and press \"Hand over to the host chosen\". "
	             "Only once it holds everything, take this device out there, then reset this one and join it "
	             "again."));
	m_restore_beside->show();
	m_restored_over = over;
	backup_at(DONE, tr("Restored. This device is starting again as the one the backup was of. With years of messages that takes a "
	                   "minute."));
	m_backup_timer->start();
}

/* A RESTORE BESIDE A THIEF, sec 2035: the two run as one device, and nothing on either
 * tells the copy from the original (sec 1967). Said before it is done, with the way that
 * keeps the old one out instead. */
bool fzn_hosts_view::restore_pressed()
{
	if (m_restore_again.confirmed(QStringLiteral("restore")))
		return true;
	m_restore_beside->setText(
	        tr("Restore only when the device this backup is of is gone for good: broken or wiped. If it may still run, "
	           "lost or stolen, both would run as you, and a friend's next message could reach whoever holds it. Then "
	           "join this device instead, with a code from another device of yours (under %1), and mark the old one "
	           "lost there. If it was your only device, press Restore again, and follow what it says after.")
	                .arg(m_join_page));
	m_restore_beside->show();
	m_join_instead->setVisible(bool(m_join_go));
	say(tr("Press Restore again to restore anyway."));
	return false;
}

void fzn_hosts_view::set_join_page(const QString &name) { m_join_page = name; }

void fzn_hosts_view::on_join_instead(std::function<void()> go)
{
	m_join_go = std::move(go);
	if (!m_join_go)
		m_join_instead->hide();
}

bool fzn_hosts_view::join_instead_shown() const { return !m_join_instead->isHidden(); }

QString fzn_hosts_view::hand_over_key() const { return m_hand_key; }

bool fzn_hosts_view::hand_over()
{
	const int row = m_table->currentRow();

	if (row < 0 || row >= m_table->rowCount() || row >= m_row_keys.size() || m_row_keys[row].isEmpty()) {
		say(tr("Choose the device that is to hold everything first."));
		return false;
	}
	m_hand_key = m_row_keys[row];
	m_hand_name = m_table->item(row, 0)->text();
	const QByteArray key = m_hand_key.toLatin1();
	/* ANOTHER ASKED ABOUT from elsewhere is waited for, a moment. */
	m_hand_waits = false;
	if (fzn_rpc_apart_ask(&m_rpc->c, key.constData()) != FZN_RPC_OK && !(m_hand_waits = fzn_rpc_apart_waits(&m_rpc->c))) {
		say(tr("Not handed over: %1").arg(failed_words(m_rpc)));
		return false;
	}
	m_hand_lacking = (size_t)-1;
	m_hand_files_looks = 0;
	m_hand_moved = QDateTime::currentSecsSinceEpoch();
	m_hand_over->setEnabled(false);
	m_hand_timer->start();
	say(tr("Asking %1 what it lacks of what is here. Do not take this device out yet.").arg(m_hand_name));
	return true;
}

int fzn_hosts_view::poll_hand_over()
{
	static fzn_rpc_apart_t a;
	const QByteArray key = m_hand_key.toLatin1();
	auto stop = [this](const QString &line, int came) {
		m_hand_timer->stop();
		m_hand_over->setEnabled(true);
		say(line);
		return came;
	};

	if (m_hand_key.isEmpty())
		return -1;
	if (m_hand_waits) {
		if (fzn_rpc_apart_ask(&m_rpc->c, key.constData()) == FZN_RPC_OK)
			m_hand_waits = false;
		else if (!fzn_rpc_apart_waits(&m_rpc->c) || QDateTime::currentSecsSinceEpoch() - m_hand_moved > 300)
			return stop(tr("Not handed over: %1").arg(failed_words(m_rpc)), -1);
		return 0;
	}
	if (fzn_rpc_apart_of(&m_rpc->c, key.constData(), &a) != FZN_RPC_OK)
		return stop(tr("Not handed over: %1").arg(failed_words(m_rpc)), -1);
	if (a.state == FZN_RPC_APART_ASKING)
		return 0;
	if (a.state == FZN_RPC_APART_ALL)
		return stop(tr("%1 holds everything of yours that is here. Now take this device out there (it will not turn "
		               "up), then reset this one and join it again with a code from %1.")
		                    .arg(m_hand_name),
		            1);
	if (a.state == FZN_RPC_APART_FAILED)
		return stop(QString::fromUtf8(a.why).contains(QLatin1String("not one in charge"))
		                    ? tr("%1 is not in charge: put it in charge first, then hand over again.").arg(m_hand_name)
		                    : tr("Not handed over: %1").arg(QString::fromUtf8(a.why)),
		            -1);
	if (a.state == FZN_RPC_APART_LACKING && a.lacking != m_hand_lacking) {
		m_hand_lacking = a.lacking;
		m_hand_moved = QDateTime::currentSecsSinceEpoch();
		say(tr("%1 still lacks %n thing(s) of yours that are here; they are being handed to it. Do not take this "
		       "device out yet.", nullptr, (int)a.lacking)
		            .arg(m_hand_name));
	}
	/* FILES ALONE, three looks running: the rest is there, and these the other fetches only when
	 * asked there, which nothing here can ask of it. */
	{
		bool files = a.state == FZN_RPC_APART_LACKING && a.kind_count > 0;
		size_t n = 0;

		for (size_t i = 0; files && i < a.kind_count; i++) {
			files = !strcmp(a.kinds[i].what, "files") || !strcmp(a.kinds[i].what, "files' keys");
			if (!strcmp(a.kinds[i].what, "files"))
				n = a.kinds[i].count;
		}
		m_hand_files_looks = files ? m_hand_files_looks + 1 : 0;
		if (m_hand_files_looks >= 3)
			return stop(tr("%1 holds every contact, message and note of yours that is here, and not %n file(s) only "
			               "this device holds, which it does not fetch from here by itself. Copy them off this device "
			               "first, or take this device out there knowing they go with it.",
			               nullptr, (int)(n ? n : a.lacking))
			                    .arg(m_hand_name),
			            -1);
	}
	/* NOTHING NEW in five minutes: what is left does not come by itself. */
	if (QDateTime::currentSecsSinceEpoch() - m_hand_moved > 300)
		return stop(tr("%1 has lacked the same for five minutes: do not take this device out yet, and try again.")
		                    .arg(m_hand_name),
		            -1);
	/* ASKED AGAIN, so each thing it lacks is offered it once more. */
	m_hand_waits = fzn_rpc_apart_ask(&m_rpc->c, key.constData()) != FZN_RPC_OK && fzn_rpc_apart_waits(&m_rpc->c);
	return 0;
}

/* IN FOURS, as a person copies it, eight to a line. */
static QString in_fours(const QString &text)
{
	QString out = text.left(5);

	for (int i = 5; i < text.size(); i += 4)
		out += ((i - 5) % 16 == 0 ? QLatin1Char('\n') : QLatin1Char(' ')) + text.mid(i, 4);
	return out;
}

bool fzn_hosts_view::make_spare()
{
	char text[FZN_RPC_SPARE_TEXT + 1], key[65];
	QStringList before;

	/* THE KEYS THERE BEFORE, sec 2028: a make the node does not answer for may
	 * have made one, and the next list says which is new. */
	{
		fzn_rpc_spare_t rows[32];
		size_t count = 0;

		if (fzn_rpc_spare_list(&m_rpc->c, rows, sizeof rows / sizeof rows[0], &count) == FZN_RPC_OK)
			for (size_t i = 0; i < count && i < sizeof rows / sizeof rows[0]; i++)
				before << QString::fromLatin1(rows[i].key).toLower();
	}
	if (fzn_rpc_spare_make(&m_rpc->c, text, sizeof text, key) != FZN_RPC_OK) {
		const bool silent = fzn_gui_rpc_unanswered(m_rpc);
		const QString why = failed_words(m_rpc);

		if (silent) {
			m_spare_before = before;
			m_spare_unsure = true;
		}
		read_spares();
		say(silent ? tr("The node did not answer: it may have made a spare that nobody saw, which nobody can use. "
		                "Where it did, it is said beside the spares, to be taken out; then make another.")
		           : why);
		return false;
	}
	/* NOT COUNTED UNTIL WRITTEN DOWN, sec 2028, and the node told so (sec 2055),
	 * so a window closed before it is said does not count it at the next start.
	 * Not kept, it counts there as it did before. */
	m_spare_unconfirmed << QString::fromLatin1(key).toLower();
	(void)spare_mark_set(m_spare_unconfirmed.last(), "shown");
	m_spare_text->setPlainText(in_fours(QString::fromLatin1(text)));
	memset(text, 0, sizeof text);
	{
		const int lines = m_spare_text->document()->blockCount();
		const QMargins in = m_spare_text->contentsMargins();
		/* IN LINES OF ITS FONT, so a character cell holds it too. */
		const int tall = lines * m_spare_text->fontMetrics().lineSpacing()
		                 + 2 * (int)m_spare_text->document()->documentMargin() + in.top() + in.bottom()
		                 + 2 * m_spare_text->frameWidth() + 4;
		m_spare_text->setMinimumHeight(tall);
		m_spare_text->setMaximumHeight(tall);
	}
	m_spare_text->show();
	m_spare_written->show();
	m_spare_make->setEnabled(false);
	read_spares();
	say(tr("Write this down, every letter, and put it somewhere your devices are not. It is not shown again and no "
	       "device keeps it. It takes devices out and puts none in charge: with every device in charge lost, only a "
	       "backup of one of them, restored, puts a device in charge again."));
	return true;
}

/* THE MARK'S KEY, sec 2055: a host's setting, `spare/written/` and the first
 * 16 bytes of the spare's key in hex, as `net/via/` names a host -- a whole
 * key would pass the 64 bytes a setting's key may have. */
static QByteArray spare_mark_key(const QString &key)
{
	return QByteArrayLiteral("spare.written.") + key.left(32).toLower().toLatin1();
}

QByteArray fzn_hosts_view::spare_mark(const QString &key)
{
	const QByteArray k = spare_mark_key(key);
	fzn_rpc_config_get_resp_t got;

	memset(&got, 0, sizeof got);
	/* UNREAD, or a node from before that declares no such key: none, and the
	 * spare counted, as before the mark was kept. */
	if (fzn_rpc_config_get(&m_rpc->c, k.constData(), (size_t)k.size(), &got) != FZN_RPC_OK || !got.set_at)
		return QByteArray();
	return QByteArray(got.value, (int)got.value_len);
}

bool fzn_hosts_view::spare_mark_set(const QString &key, const char *value)
{
	const QByteArray k = spare_mark_key(key);

	return fzn_rpc_config_set(&m_rpc->c, k.constData(), (size_t)k.size(), value, strlen(value), nullptr, 0, nullptr)
	       == FZN_RPC_OK;
}

void fzn_hosts_view::spare_written()
{
	/* ON PAPER, sec 2055: the one shown, and any shown before and never said,
	 * marked so at the node, so they count at every start. */
	QString why;

	for (const QString &k : m_spare_unconfirmed + m_spare_unsaid)
		if (!spare_mark_set(k, "written") && why.isEmpty()) {
			why = failed_words(m_rpc);
			/* ASKED AGAIN only where the node holds it as shown: a node from
			 * before keeps no mark, and counts it as before. */
			if (spare_mark(k) != "shown")
				why.clear();
		}
	m_spare_unconfirmed.clear();
	m_spare_text->clear();
	m_spare_text->hide();
	m_spare_written->hide();
	m_spare_make->setEnabled(true);
	/* READ AGAIN (fuzzypickles' window walk): read as it was made, the
	 * line went on saying "You have no spare." until Refresh. */
	read_spares();
	say(why.isEmpty() ? tr("The spare is on your paper and nowhere else.")
	                  : tr("The spare is on your paper and nowhere else. The node did not keep that it is written down "
	                       "(%1), so it is asked again when this window opens next.")
	                            .arg(why));
}

bool fzn_hosts_view::use_spare(const QString &text)
{
	const QByteArray typed = text.toUtf8();
	uint64_t seconds = 0;

	if (text.trimmed().isEmpty()) {
		say_spare(tr("Type the spare first, as you wrote it down."));
		return false;
	}
	if (fzn_rpc_spare_use(&m_rpc->c, typed.constData(), (size_t)typed.size(), &seconds) != FZN_RPC_OK) {
		say_spare(failed_words(m_rpc));
		return false;
	}
	read_spares();
	say_spare(tr("The spare counts here for %n minute(s). Take out the device that is not yours any more now, or again "
	             "if you did already.",
	             nullptr, (int)((seconds + 59u) / 60u)));
	return true;
}

QString fzn_hosts_view::spare_shown() const { return m_spare_text->toPlainText(); }

/* SAID UNDER USE IT, and on the status line for the host's log. */
void fzn_hosts_view::say_spare(const QString &line)
{
	m_spare_said->setText(line);
	m_spare_said->setVisible(!line.isEmpty());
	say(line);
}

bool fzn_hosts_view::make_secret()
{
	char words[FZN_RPC_SECRET_WORDS];
	unsigned long steps = 0;

	m_secret_acts++; /* a look asked before this is of what was */
	if (fzn_rpc_secret_make(&m_rpc->c, words, &steps) != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	/* SHOWN THIS ONCE, until the work is done or another look is taken. */
	m_secret_said->setText(tr("Your secret: %1\n\nKeep these three words in your head and nowhere else: they are not shown "
	                          "again, and no device keeps them. This device works on them for about an hour; you can go on "
	                          "meanwhile.")
	                               .arg(QString::fromLatin1(words)));
	memset(words, 0, sizeof words);
	m_secret_shown = true;
	m_secret_lost = false;
	/* WHICH WORK THEY ARE OF, so that another's end is not said to be theirs. */
	{
		fzn_rpc_secret_t s;

		m_secret_id = fzn_rpc_secret_state(&m_rpc->c, &s) == FZN_RPC_OK ? QByteArray(s.key) : QByteArray();
	}
	m_secret_said->show();
	m_secret_make->setEnabled(false);
	m_secret_stop->show();
	m_secret_timer->start();
	return true;
}

bool fzn_hosts_view::use_secret(const QString &text)
{
	const QByteArray typed = text.toUtf8();
	unsigned long steps = 0;

	if (text.trimmed().isEmpty()) {
		say(tr("Type the secret's three words first."));
		return false;
	}
	if (fzn_rpc_secret_open(&m_rpc->c, typed.constData(), (size_t)typed.size(), &steps) != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	m_secret_lost = false;
	say(tr("This device works the words through for about an hour. You can go on meanwhile."));
	read_secret();
	return true;
}

void fzn_hosts_view::read_secret()
{
	fzn_rpc_secret_t s;
	const bool known = fzn_rpc_secret_state(&m_rpc->c, &s) == FZN_RPC_OK;

	m_secret_acts++;
	show_secret(known, s);
}

void fzn_hosts_view::show_secret(bool known, const fzn_rpc_secret_t &s)
{
	const bool working = known && (s.state == FZN_RPC_SECRET_MAKING || s.state == FZN_RPC_SECRET_OPENING);

	/* STOPPED FROM ELSEWHERE, and another begun or not, sec 2189: these words open nothing,
	 * and that another's work is done is not said of them. */
	if (known && m_secret_shown
	    && (working ? !m_secret_id.isEmpty() && s.key[0] && m_secret_id != s.key : s.state == FZN_RPC_SECRET_NONE))
		m_secret_lost = true;
	if (m_secret_lost) {
		m_secret_shown = false;
		m_secret_said->setText(tr("The work on the secret you were shown was stopped before it was done: forget its three words, "
		                          "they open nothing."));
		m_secret_said->show();
		if (working)
			m_secret_timer->start();
		else
			m_secret_timer->stop();
	} else if (working) {
		const QString far = tr("%1%").arg(s.steps ? (int)(100.0 * (double)s.done / (double)s.steps) : 0);
		/* THE WORDS STAY ON SCREEN while they are being made, and are said below them. */
		if (s.state == FZN_RPC_SECRET_OPENING || !m_secret_shown)
			m_secret_said->setText(s.state == FZN_RPC_SECRET_MAKING ? tr("A secret is being made: %1 done.").arg(far)
			                                                        : tr("The secret is being opened: %1 done.").arg(far));
		m_secret_said->show();
		m_secret_timer->start();
	} else {
		m_secret_timer->stop();
		m_secret_shown = false;
		m_secret_said->setText(!known                               ? QString()
		                       : s.state == FZN_RPC_SECRET_MADE   ? tr("Your secret is made, and counts as a spare.")
		                       : s.state == FZN_RPC_SECRET_OPENED ? tr("The secret is open: it counts here for ten minutes. Take out "
		                                                               "the device that is not yours any more now.")
		                       : s.state == FZN_RPC_SECRET_WRONG  ? tr("Those words are not this estate's secret.")
		                       : s.state == FZN_RPC_SECRET_FAILED ? tr("The work on the secret failed; this device's log says why.")
		                                                          : QString());
		m_secret_said->setVisible(!m_secret_said->text().isEmpty());
	}
	m_secret_make->setEnabled(!working);
	m_secret_use->setEnabled(!working);
	m_secret_stop->setVisible(working);
}

QString fzn_hosts_view::secret_said() const { return m_secret_said->text(); }
QString fzn_hosts_view::spares() const { return m_spares->text(); }

void fzn_hosts_view::read_spares()
{
	fzn_rpc_spare_t rows[8];
	size_t count = 0;

	if (fzn_rpc_spare_list(&m_rpc->c, rows, sizeof rows / sizeof rows[0], &count) != FZN_RPC_OK) {
		m_spares->setText(m_spare_unsure ? tr("A spare may have been made that nobody saw: this is said once the node answers.")
		                                 : QString());
	} else {
		/* COUNTED ONLY WHERE SOMEBODY HAS IT, sec 2028: "You have 1 spare" of
		 * one never written down, or made unseen, was one nobody had. */
		QStringList made, keys;
		int pending = 0;

		for (size_t i = 0; i < count && i < sizeof rows / sizeof rows[0]; i++)
			keys << QString::fromLatin1(rows[i].key).toLower();
		if (m_spare_unsure) {
			for (const QString &k : keys)
				if (!m_spare_before.contains(k) && !m_spare_unconfirmed.contains(k) && !m_spare_unseen.contains(k))
					m_spare_unseen << k;
			m_spare_unsure = false;
			m_spare_before.clear();
		}
		for (int i = m_spare_unseen.size() - 1; i >= 0; i--)
			if (!keys.contains(m_spare_unseen.at(i)))
				m_spare_unseen.removeAt(i);
		m_spare_unsaid.clear();
		for (size_t i = 0; i < count && i < sizeof rows / sizeof rows[0]; i++) {
			if (m_spare_unseen.contains(keys.at((int)i)))
				continue;
			if (m_spare_unconfirmed.contains(keys.at((int)i))) {
				pending++;
				continue;
			}
			/* SHOWN IN A WINDOW SINCE CLOSED, and never said to be written
			 * down (sec 2055): the view's memory went with it, the node's mark
			 * did not. */
			if (spare_mark(keys.at((int)i)) == "shown") {
				m_spare_unsaid << keys.at((int)i);
				continue;
			}
			made << QDateTime::fromSecsSinceEpoch((qint64)rows[i].made_s).date().toString(Qt::ISODate);
		}
		QString line = made.isEmpty() && pending ? tr("You have no spare written down yet: the one shown counts once you have "
		                                              "written it down.")
		               : made.isEmpty()          ? tr("You have no spare.")
		                                         : tr("You have %n spare(s), made %1.", nullptr, (int)made.size())
		                                           .arg(made.join(QStringLiteral(", ")));
		if (!made.isEmpty() && pending)
			line += QLatin1Char(' ') + tr("The one shown counts once you have written it down.");
		if (!m_spare_unseen.isEmpty())
			line += QLatin1Char(' ')
			        + tr("%n spare(s) made when the node did not answer, which nobody saw and nobody can use: take it out.",
			             nullptr, (int)m_spare_unseen.size());
		if (!m_spare_unsaid.isEmpty())
			line += QLatin1Char(' ')
			        + tr("%n spare(s) shown here before and never said to be written down, so not counted: if you have "
			             "it on paper, press \"I have written it down\"; if not, take it out.",
			             nullptr, (int)m_spare_unsaid.size());
		m_spares->setText(line);
	}
	m_spare_drop->setVisible(!m_spare_unseen.isEmpty() || !m_spare_unsaid.isEmpty());
	m_spare_drop->setText(m_spare_unseen.isEmpty() && !m_spare_unsaid.isEmpty()
	                              ? tr("Take out the spare not written down")
	                              : tr("Take out the spare nobody saw"));
	/* SAID WRITTEN DOWN HERE TOO, for one shown before, its text gone. */
	if (m_spare_text->isHidden())
		m_spare_written->setVisible(!m_spare_unsaid.isEmpty());
	m_spares->setVisible(!m_spares->text().isEmpty());
	/* ONE IN HAND, and for how long: then it can be put away. */
	{
		uint64_t seconds = 0;
		int rc = FZN_RPC_OK;
		const int held = fzn_rpc_spare_held(&m_rpc->c, &seconds, &rc);

		m_spare_away->setVisible(held > 0);
		if (held > 0)
			m_spare_away->setText(tr("Put the spare away (it counts for %n more minute(s))", nullptr, (int)((seconds + 59u) / 60u)));
	}
}

bool fzn_hosts_view::spare_held() const { return !m_spare_away->isHidden(); }

bool fzn_hosts_view::take_out_unseen_spare()
{
	/* NOBODY SAW IT FIRST, then one shown and never said written down (sec 2055). */
	if (m_spare_unseen.isEmpty() && m_spare_unsaid.isEmpty())
		return false;
	const bool unseen = !m_spare_unseen.isEmpty();
	const QByteArray key = (unseen ? m_spare_unseen : m_spare_unsaid).first().toLatin1();

	if (fzn_rpc_root_change(&m_rpc->c, 0, key.constData(), (size_t)key.size()) != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	/* READ BACK: gone, or asked of the others in charge too. */
	read_spares();
	if (!unseen)
		say(m_spare_unsaid.contains(QString::fromLatin1(key))
		            ? tr("Asked: the spare not written down goes once another device of yours in charge asks it too.")
		            : tr("The spare not written down counts no more. Make another to write down."));
	else
		say(m_spare_unseen.contains(QString::fromLatin1(key))
		            ? tr("Asked: the spare nobody saw goes once another device of yours in charge asks it too.")
		            : tr("The spare nobody saw counts no more. Make another to write down."));
	return true;
}

bool fzn_hosts_view::put_spare_away()
{
	if (fzn_rpc_spare_away(&m_rpc->c) != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	read_spares();
	say(tr("The spare counts here no more."));
	return true;
}

void fzn_hosts_view::read_halt()
{
	char by[65];
	int halted = 0;
	QString who;

	if (fzn_rpc_halted(&m_rpc->c, &halted, by) != FZN_RPC_OK)
		halted = 0;
	/* BY NAME where it is one of these, else by its key's start. */
	for (int i = 0; halted && i < m_row_keys.size() && who.isEmpty(); i++)
		if (m_row_keys[i] == QLatin1String(by) && m_table->item(i, 0))
			who = m_table->item(i, 0)->text();
	if (halted && who.isEmpty())
		who = QString::fromLatin1(by).left(8);
	m_halted->setText(halted ? tr("Everything is halted, by %1. Take the lost device out on two of your devices, or on one "
	                              "with the spare; or take the halt back on the one that pressed it.")
	                                   .arg(who)
	                         : QString());
	m_halted->setVisible(halted);
	m_unhalt->setVisible(halted);
	m_halt->setVisible(!halted);
	{
		unsigned k = 0, offered = 0;
		size_t members = 0;
		const QSignalBlocker quiet(m_two);
		const bool known = fzn_rpc_trusted_k(&m_rpc->c, &k, &members, &offered, NULL) == FZN_RPC_OK;

		m_two->setVisible(known && (members >= 3u || k >= 2u));
		m_two_note->setVisible(known && (members >= 3u || k >= 2u));
		m_two->setChecked(known && k >= 2u);
	}
}

bool fzn_hosts_view::set_two(bool two)
{
	unsigned now = 0;

	if (fzn_rpc_trusted_k_set(&m_rpc->c, two ? 2u : 1u, &now) != FZN_RPC_OK) {
		say(tr("Not changed: %1").arg(QString::fromUtf8(m_rpc->c.error[0] ? m_rpc->c.error : fzn_gui_rpc_silent(m_rpc))));
		read_halt();
		return false;
	}
	say((two ? now >= 2u : now == 1u) ? (two ? tr("Changes to who is in charge take two of your devices now.")
	                                         : tr("One device is enough to change who is in charge now."))
	                                  : tr("Asked: it holds once another device of yours in charge asks it too."));
	read_halt();
	return true;
}

bool fzn_hosts_view::two_shown() const { return !m_two->isHidden(); }
bool fzn_hosts_view::two_checked() const { return m_two->isChecked(); }

bool fzn_hosts_view::halt()
{
	if (!m_halt_again.confirmed(QStringLiteral("halt"))) {
		say(tr("Press again to halt everything: nobody will have a say in who is in charge until it is lifted."));
		return false;
	}
	size_t wants = 0;

	if (fzn_rpc_halt_wants(&m_rpc->c, 1, &wants) != FZN_RPC_OK) {
		say(tr("Not halted: %1").arg(QString::fromUtf8(m_rpc->c.error[0] ? m_rpc->c.error : fzn_gui_rpc_silent(m_rpc))));
		return false;
	}
	/* SIGNED, AND NOT YET SO, sec 2034: it was said halted where k wanted more. */
	if (wants)
		say(tr("Not halted yet: it takes %n more of your devices in charge. Press Halt everything on another of them "
		       "too; until then nothing is halted.",
		       nullptr, (int)wants));
	else
		say(tr("Halted. Every device of yours goes silent as it hears."));
	read_halt();
	return true;
}

bool fzn_hosts_view::unhalt()
{
	size_t wants = 0;

	if (fzn_rpc_halt_wants(&m_rpc->c, 0, &wants) != FZN_RPC_OK) {
		say(tr("Not taken back: %1").arg(QString::fromUtf8(m_rpc->c.error[0] ? m_rpc->c.error : fzn_gui_rpc_silent(m_rpc))));
		return false;
	}
	if (wants)
		say(tr("The halt stands until %n more of the devices that pressed it take it back too: press Take the halt "
		       "back there as well.",
		       nullptr, (int)wants));
	else
		say(tr("The halt is taken back."));
	read_halt();
	return true;
}

QString fzn_hosts_view::halted() const { return m_halted->text(); }

void fzn_hosts_view::read_backed_up()
{
	uint64_t when = 0;

	if (fzn_rpc_backup_when(&m_rpc->c, &when) != FZN_RPC_OK)
		m_backed_up->clear();
	else if (!when)
		m_backed_up->setText(tr("This device has never been backed up."));
	else
		m_backed_up->setText(
		        tr("Last backed up %1.")
		                .arg(QDateTime::fromSecsSinceEpoch((qint64)when).date().toString(Qt::ISODate)));
	m_backed_up->setVisible(!m_backed_up->text().isEmpty());
}

QString fzn_hosts_view::backed_up() const { return m_backed_up->text(); }

QStringList fzn_hosts_view::rows() const
{
	QStringList out;
	for (int i = 0; i < m_table->rowCount(); i++) {
		QStringList cells;
		for (int k = 0; k < m_table->columnCount(); k++)
			cells << m_table->item(i, k)->text();
		out << cells.join(QStringLiteral(" | "));
	}
	return out;
}

QString fzn_hosts_view::address_text() const { return m_address->text(); }

QString fzn_hosts_view::status() const { return m_status->text(); }

void fzn_hosts_view::set_chain_text(const QString &chain)
{
	m_chain->setText(chain);
	if (!chain.isEmpty()) {
		m_more->setChecked(true);
		open_part(m_chain_part);
	}
}

void fzn_hosts_view::open_part(int part)
{
	for (int i = 0; i < m_parts.size(); i++) {
		const bool on = i == part;

		m_parts.at(i).name->setChecked(on);
		m_parts.at(i).name->setText((on ? QStringLiteral("\u25be ") : QStringLiteral("\u25b8 ")) + m_parts.at(i).name->accessibleName());
		m_parts.at(i).body->setVisible(on);
	}
}

int fzn_hosts_view::part_open() const
{
	for (int i = 0; i < m_parts.size(); i++)
		if (m_parts.at(i).name->isChecked())
			return i;
	return -1;
}

QStringList fzn_hosts_view::part_names() const
{
	QStringList out;

	for (const part &p : m_parts)
		out << p.name->accessibleName();
	return out;
}

QString fzn_hosts_view::granted_chain() const { return m_given->text(); }

bool fzn_hosts_view::chain_drawn() const { return m_chain_qr->has_code(); }

QStringList fzn_hosts_view::granted() const { return m_granted_said; }

/* THE CHOSEN HOST MADE AN ADMIN: the node grants it and answers the chain,
 * which the person carries to that host and applies there. */
bool fzn_hosts_view::make_admin()
{
	const int row = m_table->currentRow();
	auto *hosts = new fzn_gui_siblings;
	fzn_rpc_cap_grant_resp_t out;
	const QString name = row >= 0 && row < m_table->rowCount() ? m_table->item(row, 0)->text() : QString();
	/* THE ROW'S OWN KEY: the first of its name was granted, and two may bear one. */
	const QByteArray chosen = QByteArray::fromHex(chosen_key().toLatin1());
	size_t i;
	const uint8_t *key = nullptr;

	if (chosen.size() != 32 || fzn_gui_sibling_list(&m_rpc->c, hosts) != FZN_RPC_OK) {
		if (chosen.size() == 32)
			say(failed_words(m_rpc));
		delete hosts;
		return false;
	}
	for (i = 0; i < hosts->count && !key; i++)
		if (!memcmp(hosts->entries[i].host_pubkey, chosen.constData(), 32))
			key = hosts->entries[i].host_pubkey;
	if (!key || fzn_rpc_cap_grant(&m_rpc->c, FZN_RPC_CAP_ADMIN, key, 0, &out) != FZN_RPC_OK) {
		say(key ? failed_words(m_rpc) : tr("%1 is no longer one of this user's hosts.").arg(name));
		delete hosts;
		return false;
	}
	delete hosts;
	refresh();
	m_given->setText(QString::fromUtf8((const char *)out.chain_blob, (int)out.chain_blob_len));
	m_chain_qr->show_text(m_given->text(), FZN_QR_LEVEL_M);
	m_chain_qr->setVisible(m_chain_qr->has_code());
	say(tr("%1 is granted admin. Carry the chain above to it and apply it there.").arg(name));
	return true;
}

/* A CHAIN GIVEN TO THIS HOST, kept: its node starts again in place to act
 * with it. */
bool fzn_hosts_view::apply_chain()
{
	const QByteArray chain = m_chain->text().trimmed().toUtf8();

	if (chain.isEmpty()) {
		say(tr("Paste the chain another host gave this one."));
		return false;
	}
	if (fzn_rpc_cap_install(&m_rpc->c, FZN_RPC_CAP_ADMIN, (const uint8_t *)chain.constData(), (size_t)chain.size())
	    != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	m_chain->clear();
	say(tr("Applied: this host is an admin now, and its node has started again with it."));
	/* TOLD (sec 1553): the host refreshes what it shows of this host's
	 * authority. */
	if (m_capabilities_changed)
		m_capabilities_changed();
	return true;
}

/* A PHONE'S WIDTH, sec 1558 -- below sec 1271's line, or as the host pins
 * it: the key column folds away, choosing a row saying the whole key
 * (secs 1546, 1556). */
void fzn_hosts_view::resizeEvent(QResizeEvent *event)
{
	QWidget::resizeEvent(event);
	const bool narrow = fzn_phone_layout(event->size().width());
	m_table->setColumnHidden(1, narrow);
}
