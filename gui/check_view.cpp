/* See check_view.h. */
#include "check_view.h"
#include "answer_near.h"
#include "camera_feed.h"
#include "phone_layout.h"
#include "plain_label.h"
#include "qr_frame.h"
#include "qr_view.h"
#include "rpc_ask.h"

#include <QDateTime>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QImage>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>

fzn_check_view::fzn_check_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc), m_reader(new fzn_qr_frame_reader)
{
	fzn_phone_layout_watch(this);
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	m_intro = fzn_plain_label(this);
	m_intro->setWordWrap(true);
	m_number = fzn_plain_label(this);
	{
		QFont f = QFontDatabase::systemFont(QFontDatabase::FixedFont);

		/* BY WHICH IT HAS: a font given in pixels, as Android's are, has no points. */
		if (f.pixelSize() > 0)
			f.setPixelSize(f.pixelSize() * 5 / 4);
		else
			f.setPointSizeF(f.pointSizeF() * 1.25);
		m_number->setFont(f);
	}
	m_number->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
	m_qr = new fzn_qr_view(this);
	m_qr->setAccessibleName(tr("The number as a code, for their camera"));
	m_theirs = new QLineEdit(this);
	m_theirs->setPlaceholderText(tr("Their number, if they sent it"));
	m_theirs->setAccessibleName(tr("Their number"));
	m_theirs->setInputMethodHints(Qt::ImhPreferNumbers | Qt::ImhNoPredictiveText);
	m_scan = new QPushButton(tr("Scan theirs"), this);
	m_scan->setAccessibleName(tr("Scan the code on their screen with the camera"));
	m_scan->setEnabled(fzn_qr_frame_reader::built() && fzn_camera_feed::built());
	m_same = new QPushButton(this);
	m_since = fzn_plain_label(this);
	m_since->setWordWrap(true);
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);
	m_camera = new fzn_camera_feed(
	        this,
	        [this](const QImage &frame) { (void)scan_frame(frame); },
	        [this]() {
		        m_scan->setText(tr("Scan theirs"));
		        m_status->setText(m_camera->why());
	        });
	m_camera->set_gray(true);

	auto *acts = new QHBoxLayout;
	acts->addWidget(m_same);
	acts->addWidget(m_scan);
	acts->addStretch(1);
	auto *col = new QVBoxLayout(this);
	col->setContentsMargins(0, 0, 0, 0); /* qtty-allow: none at all, in pixels or cells */
	col->addWidget(m_intro);
	col->addWidget(m_number);
	col->addWidget(m_qr);
	col->addWidget(m_theirs);
	col->addLayout(acts);
	col->addWidget(m_since);
	col->addWidget(m_status);
	col->addStretch(1);

	connect(m_same, &QPushButton::clicked, [this]() { say_checked(!m_checked_s); });
	connect(m_theirs, &QLineEdit::returnPressed, [this]() { compare(m_theirs->text()); });
	connect(m_scan, &QPushButton::clicked, [this]() {
		if (m_camera->running()) {
			stop_camera();
			return;
		}
		if (!m_camera->start()) {
			m_status->setText(m_camera->why());
			return;
		}
		m_scanned.clear();
		m_scan->setText(tr("Stop the camera"));
		m_status->setText(tr("Point the camera at the code on their screen."));
	});
	fzn_answer_near(this, m_status);
	shown();
}

fzn_check_view::~fzn_check_view()
{
	delete m_camera;
	delete m_reader;
	delete m_rpc;
}

bool fzn_check_view::fail()
{
	m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
	return false;
}

void fzn_check_view::stop_camera()
{
	m_camera->stop();
	m_scan->setText(tr("Scan theirs"));
}

void fzn_check_view::shown()
{
	const bool have = !m_digits.isEmpty();

	m_intro->setText(tr("%1 sees the same number under your name, unless somebody stands between you. Have them read it to "
	                    "you over a call, or hold the two side by side.").arg(m_name));
	m_number->setText(number());
	m_intro->setVisible(have);
	m_number->setVisible(have);
	if (have)
		m_qr->show_text(QStringLiteral("FZK1:") + m_digits, FZN_QR_LEVEL_M);
	m_qr->setVisible(have && m_qr->has_code());
	m_theirs->setVisible(have);
	m_scan->setVisible(have && m_scan->isEnabled());
	m_same->setVisible(have);
	m_same->setText(m_checked_s ? tr("Not checked after all") : tr("They are the same"));
	m_since->setText(m_checked_s ? tr("Checked on %1.").arg(QDateTime::fromSecsSinceEpoch((qint64)m_checked_s).toString(QStringLiteral("yyyy-MM-dd")))
	                             : QString());
	m_since->setVisible(m_checked_s != 0);
}

bool fzn_check_view::show_for(const QString &key, const QString &name)
{
	fzn_rpc_contact_check_t k;
	const QByteArray who = key.toLatin1();

	if (key != m_key) {
		stop_camera();
		m_theirs->clear();
		m_status->clear();
	}
	m_key = key;
	m_name = name;
	m_digits.clear();
	m_checked_s = 0;
	if (!key.isEmpty()) {
		if (fzn_rpc_contact_check(&m_rpc->c, who.constData(), (size_t)who.size(), &k) != FZN_RPC_OK) {
			(void)fail();
		} else {
			m_digits = QString::fromLatin1(k.digits);
			m_checked_s = k.checked_s;
		}
	}
	shown();
	return !m_digits.isEmpty();
}

bool fzn_check_view::compare(const QString &theirs)
{
	fzn_rpc_contact_check_t mine;
	const QByteArray said = theirs.trimmed().toUtf8(), digits = m_digits.toLatin1();

	if (digits.isEmpty())
		return false;
	memset(&mine, 0, sizeof mine);
	snprintf(mine.digits, sizeof mine.digits, "%s", digits.constData());
	const int same = fzn_rpc_contact_check_same(&mine, said.constData(), (size_t)said.size());

	if (same < 0) {
		m_status->setText(tr("That is not such a number: it has 60 digits."));
		return false;
	}
	if (!same) {
		/* SAID BEFORE IS UNSAID, as it is not so. */
		if (m_checked_s)
			(void)say_checked(false);
		m_status->setText(tr("NOT the same. Either that is the number under another contact, or somebody stands between you and "
		                     "%1 and reads what you write. Remove them, and add them from a card they hand you themselves.").arg(m_name));
		return false;
	}
	return say_checked(true);
}

bool fzn_check_view::scan_frame(const QImage &frame)
{
	const QByteArray text = m_reader->read(frame, 4400u);

	/* THE SAME CODE AGAIN is the frames after the one read. */
	if (text.isEmpty() || text == m_scanned)
		return false;
	m_scanned = text;
	if (!text.startsWith("FZK1:")) {
		m_status->setText(tr("That code is another. Theirs is under the number, where they check you."));
		return false;
	}
	stop_camera();
	return compare(QString::fromLatin1(text));
}

bool fzn_check_view::say_checked(bool on)
{
	const QByteArray who = m_key.toLatin1();
	fzn_rpc_contact_check_t k;

	if (who.isEmpty())
		return false;
	if (fzn_rpc_contact_checked_set(&m_rpc->c, who.constData(), (size_t)who.size(), on, &k) != FZN_RPC_OK)
		return fail();
	m_checked_s = k.checked_s;
	shown();
	m_status->setText(on ? tr("The same: nobody stands between you and %1. Your other devices know it too.").arg(m_name)
	                     : tr("%1 is not said to be checked any more.").arg(m_name));
	return true;
}

/* TWELVE FIVES, three to a line, which a phone has room for. */
QString fzn_check_view::number() const
{
	QString out;

	for (int i = 0; i < m_digits.size(); i += 5)
		out += (i == 0 ? QString() : i % 15 == 0 ? QStringLiteral("\n") : QStringLiteral("  ")) + m_digits.mid(i, 5);
	return out;
}

QString fzn_check_view::status() const { return m_status->text(); }
