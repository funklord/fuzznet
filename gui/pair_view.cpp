/* Joining this device to its person's other hosts, as a widget: gui/pair_view.h, sec 2004. */
#include "pair_view.h"
#include "answer_near.h"
#include "enter_key.h"
#include "plain_label.h"

#include "camera_feed.h"
#include "qr_frame.h"
#include "rpc_ask.h"

#include <qtkit/qtkit_activity.h>

#include <QByteArray>
#include <QFileDialog>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QImage>
#include <QInputMethod>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>

extern "C" {
#include "../hex/hex.h"
#include "../node/invite.h"
}

/* A LOOK A SECOND for the five minutes the node goes on asking. */
#define JOIN_LOOK_MS 1000
#define JOIN_LOOKS 300
/* A WHILE: past it the view asks whether the host can be reached at all
 * (netcfgd's pairing page, 10.720), rather than only "a few minutes". */
#define JOIN_LOOKS_PATIENT 20
/* THE CAMERA'S PICTURES COUNTED a second at a time -- eight of them, the feed
 * handing on one every 125 ms -- so "not aimed yet" is told from "not
 * working" without a preview (netcfgd's code reader). */
#define FRAMES_SAID_EVERY 8

struct fzn_pair_view::keys {
	uint8_t before[32]; /* whom this host served as when the join began */
	QString user, host; /* once joined, 64 hex each */
};

static QString failed_words(const fzn_gui_rpc *r)
{
	return QString::fromUtf8(fzn_gui_rpc_silent(r));
}

static QString hex_words(const uint8_t key[32])
{
	char hex[65];

	fzn_hex_encode(key, 32, hex);
	return QString::fromLatin1(hex, 64);
}

fzn_pair_view::fzn_pair_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_keys(new keys), m_rpc(new fzn_gui_rpc), m_reader(new fzn_qr_frame_reader)
{
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);

	/* WRAPPED, so a sentence never sets the view's width (sec 1120). */
	m_intro = fzn_plain_label(tr("Join this device to your other hosts with a code made on one of them."), this);
	m_intro->setWordWrap(true);
	m_code = new QLineEdit(this);
	m_code->setPlaceholderText(QStringLiteral("FZI1:..."));
	m_code->setAccessibleName(tr("A code from another of your hosts"));
	/* A CODE, not words: a phone's keyboard neither guesses nor capitalises
	 * it (netcfgd's pairing page). */
	m_code->setInputMethodHints(Qt::ImhNoPredictiveText | Qt::ImhNoAutoUppercase | Qt::ImhPreferLatin);
	fzn_enter_key(m_code, Qt::EnterKeyGo);
	m_join = new QPushButton(tr("Join"), this);
	m_join->setAccessibleName(tr("Join with that code"));
	m_scan_camera = new QPushButton(tr("Scan with the camera"), this);
	m_scan_camera->setAccessibleName(tr("Join with a code the camera sees"));
	m_scan_camera->setEnabled(can_scan_camera());
	/* SAID, not missing: a button greyed with no reason reads as broken. */
	if (!can_scan_camera())
		m_scan_camera->setToolTip(can_scan() ? tr("This build has no camera. Type the code, or scan a picture of it.")
		                                     : tr("This build cannot read a code from a picture. Type the code instead."));
	m_scan_file = new QPushButton(tr("Scan a picture..."), this);
	m_scan_file->setAccessibleName(tr("Join with the code in a picture"));
	m_scan_file->setEnabled(can_scan());
	m_camera = new fzn_camera_feed(
	        this,
	        [this](const QImage &frame) {
		        if (scan_frame(frame)) {
			        stop_camera();
			        return;
		        }
		        if (++m_frames % FRAMES_SAID_EVERY == 0 && !m_join_looks)
			        m_status->setText(tr("Point the camera at the code on your other host. "
			                             "%n picture(s) looked at.",
			                             nullptr, m_frames));
	        },
	        [this]() {
		        m_scan_camera->setText(tr("Scan with the camera"));
		        m_status->setText(m_camera->why());
	        });
	/* A CODE TO READ, not a face to show: the luma plane is enough. */
	m_camera->set_gray(true);
	m_join_timer = new QTimer(this);
	m_join_timer->setInterval(JOIN_LOOK_MS);
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);

	auto *col = new QVBoxLayout(this);
	auto *join_row = new QHBoxLayout;
	/* A ROW OF ITS OWN: beside the code and Join, they made the view wider
	 * than a phone. */
	auto *scan_row = new QHBoxLayout;

	col->addWidget(m_intro);
	join_row->addWidget(m_code, 1);
	join_row->addWidget(m_join);
	scan_row->addWidget(m_scan_camera);
	scan_row->addWidget(m_scan_file);
	scan_row->addStretch(1);
	/* ABOVE THE STATUS, not at the foot: a phone's keyboard rises over the
	 * bottom of the screen, and a person has to see what they type. */
	col->addLayout(join_row);
	col->addLayout(scan_row);
	col->addWidget(m_status);

	/* COMMITTED FIRST: a phone's keyboard may hold the last of what was
	 * typed as a composition, which `text()` leaves out (netcfgd). */
	auto typed = [this]() {
		if (QGuiApplication::inputMethod())
			QGuiApplication::inputMethod()->commit();
		join(m_code->text());
	};
	connect(m_join, &QPushButton::clicked, typed);
	/* ENTER IN THE CODE'S FIELD JOINS, as Join does -- not while a join is
	 * already asking, which Join being off says. */
	connect(m_code, &QLineEdit::returnPressed, [this, typed]() {
		if (m_join->isEnabled())
			typed();
	});
	connect(m_join_timer, &QTimer::timeout, [this]() { poll_join(); });
	connect(m_scan_camera, &QPushButton::clicked, [this]() {
		if (camera_running())
			stop_camera();
		else
			scan_camera();
	});
	connect(m_scan_file, &QPushButton::clicked, [this]() {
		QString path = QFileDialog::getOpenFileName(this, tr("A picture of the code"), QString(),
		                                            qtkit_name_filter(tr("Pictures (*.png *.jpg *.jpeg *.bmp *.webp)")));
		if (!path.isEmpty())
			scan_file(path);
	});
	/* AN ACT's ANSWER UNDER THE ACT, sec 1731. */
	fzn_answer_near(this, m_status);
}

fzn_pair_view::~fzn_pair_view()
{
	delete m_camera;
	delete m_reader;
	delete m_rpc;
	delete m_keys;
}

void fzn_pair_view::on_joined(joined_t joined) { m_joined = std::move(joined); }

void fzn_pair_view::set_intro(const QString &words)
{
	m_intro->setText(words);
	m_intro->setVisible(!words.isEmpty());
}

/* WHILE THE NODE ASKS, the code stays as typed and no second one is taken. */
void fzn_pair_view::asking(bool on)
{
	m_join->setEnabled(!on);
	m_code->setReadOnly(on);
}

bool fzn_pair_view::join(const QString &code)
{
	QByteArray text = code.trimmed().toLatin1();

	if (fzn_rpc_device_join_begin(&m_rpc->c, text.constData(), (size_t)text.size(), m_keys->before)
	    != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	asking(true);
	m_join_looks = JOIN_LOOKS;
	m_join_timer->start();
	m_status->setText(tr("Asking the code's host. This can take a few minutes."));
	return true;
}

int fzn_pair_view::poll_join()
{
	uint8_t host[32], user[32];
	int joined = 0;

	if (!m_join_looks)
		return 0;
	(void)fzn_rpc_device_joined(&m_rpc->c, m_keys->before, &joined);
	/* JOINED ONCE THE KEYS ARE READ: a node starting again under its new
	 * user may answer one look and not the next, which is still asking. */
	if (joined && fzn_rpc_identity(&m_rpc->c, host, user) == FZN_RPC_OK) {
		m_join_looks = 0;
		m_join_timer->stop();
		asking(false);
		m_code->clear();
		m_keys->user = hex_words(user);
		m_keys->host = hex_words(host);
		m_status->setText(tr("This device is one of your hosts now."));
		if (m_joined)
			m_joined(m_keys->user, m_keys->host);
		return 1;
	}
	/* REFUSED BY THE CODE'S HOST, sec 2035: its reason and what to do, at once, where the
	 * person waited five minutes for "did not answer" while the host's log knew why. */
	{
		int state = FZN_RPC_JOIN_ASKING;
		char why[FZN_RPC_JOIN_WHY_MAX + 1];

		if (fzn_rpc_device_join_state(&m_rpc->c, &state, why) == FZN_RPC_OK && state == FZN_RPC_JOIN_REFUSED) {
			m_join_looks = 0;
			m_join_timer->stop();
			asking(false);
			m_status->setText(tr("The code's host would not let this device in: %1.").arg(QString::fromUtf8(why)));
			return 0;
		}
		m_rpc->c.error[0] = '\0';
	}
	if (--m_join_looks == 0) {
		m_join_timer->stop();
		asking(false);
		m_status->setText(tr("The code's host did not answer. Make a new code there and try again."));
	} else if (m_join_looks == JOIN_LOOKS - JOIN_LOOKS_PATIENT) {
		m_status->setText(tr("Still asking the code's host. Is this device on a network that reaches it?"));
	}
	return 0;
}

bool fzn_pair_view::joining() const { return m_join_looks != 0; }

bool fzn_pair_view::can_scan() { return fzn_qr_frame_reader::built(); }

bool fzn_pair_view::can_scan_camera() { return can_scan() && fzn_camera_feed::built(); }

bool fzn_pair_view::scan_frame(const QImage &frame)
{
	if (!can_scan()) {
		m_status->setText(tr("This build cannot read a code from a picture. Type the code instead."));
		return false;
	}
	/* A JOIN UNDER WAY takes no second code: the frames that follow the one
	 * read are the same code, again and again. */
	if (m_join_looks || frame.isNull())
		return false;
	const QByteArray text = m_reader->read(frame, FZN_INVITE_TEXT_MAX + 64u);
	if (text.isEmpty())
		return false;
	if (!text.startsWith(FZN_INVITE_TEXT_PREFIX)) {
		m_status->setText(tr("That code is not a join code. Scan the code shown under \"Make a code\" on your other host."));
		return false;
	}
	m_code->setText(QString::fromLatin1(text));
	return join(m_code->text());
}

bool fzn_pair_view::scan_camera()
{
	if (!can_scan()) {
		m_status->setText(tr("This build cannot read a code from a picture. Type the code instead."));
		return false;
	}
	if (!m_camera->start()) {
		m_status->setText(m_camera->why());
		return false;
	}
	m_frames = 0;
	m_scan_camera->setText(tr("Stop the camera"));
	m_status->setText(tr("Point the camera at the code on your other host."));
	return true;
}

void fzn_pair_view::stop_camera()
{
	m_camera->stop();
	m_scan_camera->setText(tr("Scan with the camera"));
}

bool fzn_pair_view::camera_running() const { return m_camera->running(); }

fzn_camera_feed *fzn_pair_view::camera() const { return m_camera; }

bool fzn_pair_view::scan_file(const QString &path)
{
	QImage picture(path);

	if (picture.isNull()) {
		m_status->setText(tr("That file is not a picture this program can read."));
		return false;
	}
	if (m_join_looks)
		return false;
	/* CLEARED FIRST, so a scan that found nothing is told from one that
	 * said why. */
	m_status->clear();
	if (scan_frame(picture))
		return true;
	if (m_status->text().isEmpty())
		m_status->setText(tr("No code was found in that picture."));
	return false;
}

QString fzn_pair_view::status() const { return m_status->text(); }

QString fzn_pair_view::user_key() const { return m_keys->user; }

QString fzn_pair_view::host_key() const { return m_keys->host; }
