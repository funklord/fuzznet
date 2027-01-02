/* Joining this device to its person's other hosts, as a widget: gui/pair_view.h, sec 2004. */
#include "pair_view.h"
#include "answer_near.h"
#include "plain_label.h"

#include "camera_feed.h"
#include "picture_load.h"
#include "qr_frame.h"
#include "rpc_ask.h"
#include "tab_as_read.h"

#include <qtkit/qtkit_field.h>
#include <qtkit/qtkit_flow_layout.h>
#include <qtkit/qtkit_activity.h>

#include <QByteArray>
#include <QFileDialog>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHash>
#include <QImage>
#include <QInputMethod>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSysInfo>
#include <QTimer>
#include <QVBoxLayout>

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifdef Q_OS_ANDROID
#include <QJniObject>
#include <QtCore/qcoreapplication_platform.h>
#endif

#include <string.h>

extern "C" {
#include "../hex/hex.h"
#include "../node/invite.h"
}

/* A LOOK A SECOND for as long as the node goes on asking the code's host
 * (FZN_INVITE_ASK_FOR_S, sec 2042): the node's own `get join` saying it has
 * stopped ends the looking sooner. */
#define JOIN_LOOK_MS 1000
#define JOIN_LOOKS ((int)FZN_INVITE_ASK_FOR_S)
/* A WHILE: past it the view asks whether the host can be reached at all
 * (netcfgd's pairing page, 10.720), rather than only "a few minutes". */
#define JOIN_LOOKS_PATIENT 20
/* THE CAMERA'S PICTURES COUNTED a second at a time -- eight of them, the feed
 * handing on one every 125 ms -- so "not aimed yet" is told from "not
 * working" without a preview (netcfgd's code reader). */
#define FRAMES_SAID_EVERY 8
/* THE CAMERA STOPS BY ITSELF after a minute with no code joined (sec 2042):
 * left running on a phone put down, it is the battery. */
#define SCAN_FOR_MS 60000

/* THE KEYS A JOB IS KEPT BY: one hand-over of a code and one look at a time. */
#define JOB_BEGIN QStringLiteral("begin")
#define JOB_LOOK QStringLiteral("look")
#define JOB_NAME QStringLiteral("name")

/* THE SETTING a device's name is, sec 848, and its length at the most. */
#define NAME_KEY "host.name"
#define NAME_KEY_LEN 9u
#define NAME_BYTES_MAX 32

struct fzn_pair_view::keys {
	uint8_t before[32]; /* whom this host served as when the join began */
	QByteArray code; /* and the code, while it is asked by (sec 2189) */
	QString user, host; /* once joined, 64 hex each */
};

/* ONE ASKING OFF THE WINDOW'S THREAD (sec 2042, the shape of sec 2030): what
 * it is kept by, and whether the view stopped waiting for it -- then nothing
 * it found is shown. */
struct fzn_pair_view::job {
	std::atomic<bool> stop{ false };
	QString key;
};

/* THE VIEW, AS A THREAD SEES IT: set to nothing under the lock as it goes, so
 * that a thread ending after it posts nothing to it. */
struct fzn_pair_view::life {
	std::mutex lock;
	fzn_pair_view *view = nullptr;
};

/* A JOB'S CLIENT ON A PROGRAM'S ASK NOT SAID SAFE ON THREADS: each line
 * handed to the window and asked there. */
struct fzn_pair_view::hand {
	fzn_notebook_view_ask_t ask;
	void *ctx;
	std::shared_ptr<life> alive;
	std::shared_ptr<job> j;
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

/* CUT TO WHAT A NAME HOLDS, between two characters. */
static QString name_that_fits(QString name)
{
	name = name.simplified();
	while (name.toUtf8().size() > NAME_BYTES_MAX) {
		name.chop(1);
		if (!name.isEmpty() && name.back().isHighSurrogate())
			name.chop(1);
	}
	return name.trimmed();
}

/* WHAT THE SYSTEM CALLS THIS DEVICE: on Android the name its owner gave it or its model, as the
 * host name there is "localhost" on every one; elsewhere the host name without its domain. */
static QString system_name()
{
#ifdef Q_OS_ANDROID
	const QJniObject context = QNativeInterface::QAndroidApplication::context();
	const QJniObject resolver =
	        context.isValid()
	                ? context.callObjectMethod("getContentResolver", "()Landroid/content/ContentResolver;")
	                : QJniObject();
	QString name;

	if (resolver.isValid())
		name = QJniObject::callStaticObjectMethod(
		               "android/provider/Settings$Global", "getString",
		               "(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;",
		               resolver.object(), QJniObject::fromString(QStringLiteral("device_name")).object<jstring>())
		               .toString();
	if (name.isEmpty())
		name = QJniObject::getStaticObjectField<jstring>("android/os/Build", "MODEL").toString();
	return name_that_fits(name);
#else
	const QString name = QSysInfo::machineHostName().section(QLatin1Char('.'), 0, 0);

	return name == QLatin1String("localhost") ? QString() : name_that_fits(name);
#endif
}

fzn_pair_view::fzn_pair_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_keys(new keys), m_ask(ask), m_ask_ctx(ask_ctx), m_reader(new fzn_qr_frame_reader),
      m_life(std::make_shared<life>())
{
	m_life->view = this;
	m_where = tr("the code shown under \"Make a code\" on your other host");

	/* WRAPPED, so a sentence never sets the view's width (sec 1120). */
	m_intro = fzn_plain_label(tr("Join this device to your other hosts with a code made on one of them."), this);
	m_intro->setWordWrap(true);
	m_code = new QLineEdit(this);
	m_code->setPlaceholderText(QStringLiteral("FZI1:..."));
	m_code->setAccessibleName(tr("A code from another of your hosts"));
	/* A CODE, not words: a phone's keyboard neither guesses nor capitalises
	 * it (netcfgd's pairing page). */
	m_code->setInputMethodHints(Qt::ImhNoPredictiveText | Qt::ImhNoAutoUppercase | Qt::ImhPreferLatin);
	qtkit_enter_key(m_code, Qt::EnterKeyGo);
	m_name_row = new QWidget(this);
	m_name = new QLineEdit(system_name(), m_name_row);
	m_name->setAccessibleName(tr("What this device is called"));
	m_name->setPlaceholderText(tr("anna's phone"));
	auto *name_label = fzn_plain_label(tr("This device is called"), m_name_row);
	name_label->setBuddy(m_name);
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
		        if (++m_frames % FRAMES_SAID_EVERY == 0 && !joining())
			        m_status->setText(tr("Point the camera at the code on your other host. "
			                             "%n picture(s) looked at.",
			                             nullptr, m_frames));
	        },
	        [this]() {
		        m_scan_bound->stop();
		        m_scan_camera->setText(tr("Scan with the camera"));
		        m_status->setText(m_camera->why());
	        });
	/* A CODE TO READ, not a face to show: the luma plane is enough; and the
	 * camera on the back, which a person points at another screen (sec 2042). */
	m_camera->set_gray(true);
	m_camera->set_back(true);
	m_join_timer = new QTimer(this);
	m_join_timer->setInterval(JOIN_LOOK_MS);
	m_scan_bound = new QTimer(this);
	m_scan_bound->setSingleShot(true);
	m_scan_bound->setInterval(SCAN_FOR_MS);
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);

	auto *col = new QVBoxLayout(this);
	auto *join_row = new QHBoxLayout;
	/* A ROW OF ITS OWN: beside the code and Join, they made the view wider
	 * than a phone. And two, where the text is large. */
	auto *scan_row = new qtkit_flow_layout(nullptr, 0);

	col->addWidget(m_intro);
	/* THE NAME FIRST, sec 2208: a code scanned joins at once, and asks for nothing after. */
	auto *name_flow = new qtkit_flow_layout(m_name_row, 0);
	name_flow->addWidget(name_label);
	name_flow->addWidget(m_name);
	col->addWidget(m_name_row);
	join_row->addWidget(m_code, 1);
	join_row->addWidget(m_join);
	scan_row->addWidget(m_scan_camera);
	scan_row->addWidget(m_scan_file);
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
	connect(m_scan_bound, &QTimer::timeout, [this]() {
		if (!camera_running())
			return;
		stop_camera();
		m_status->setText(tr("No code found. Move closer, and press Scan again."));
	});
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
	setTabOrder(m_name, m_code);
	/* AN ACT's ANSWER UNDER THE ACT, sec 1731. */
	fzn_answer_near(this, m_status);
	fzn_tab_as_read(this);
}

fzn_pair_view::~fzn_pair_view()
{
	/* A THREAD STILL ASKING posts nothing to a view gone, and a line it
	 * waits on the window for is not asked. */
	{
		std::lock_guard<std::mutex> hold(m_life->lock);
		m_life->view = nullptr;
	}
	for (const std::shared_ptr<job> &j : m_jobs)
		j->stop = true;
	delete m_camera;
	delete m_reader;
	delete m_keys;
}

QString fzn_pair_view::name_text() const { return m_name->text(); }

void fzn_pair_view::set_name_text(const QString &name)
{
	m_name->setText(name);
	m_name->setModified(true);
}

void fzn_pair_view::show_name_field(bool on)
{
	m_name_on = on;
	m_name_row->setVisible(on);
}

void fzn_pair_view::showEvent(QShowEvent *event)
{
	QWidget::showEvent(event);
	read_name();
}

/* WHAT IT IS CALLED ALREADY, in place of what the system calls it, unless one is being typed. */
void fzn_pair_view::read_name()
{
	if (!m_name_on || m_name_read || m_jobs.contains(JOB_NAME))
		return;
	m_name_read = true;
	(void)run(JOB_NAME, [this](fzn_gui_rpc *rpc) -> std::function<void()> {
		fzn_rpc_config_get_resp_t own;

		memset(&own, 0, sizeof own);
		if (fzn_rpc_config_get(&rpc->c, NAME_KEY, NAME_KEY_LEN, &own) != FZN_RPC_OK || !own.set_at)
			return []() {};
		const QString name = QString::fromUtf8(own.value, (int)own.value_len);

		return [this, name]() {
			if (!m_name->isModified())
				m_name->setText(name);
		};
	});
}

void fzn_pair_view::on_joined(joined_t joined) { m_joined = std::move(joined); }

void fzn_pair_view::on_code(code_t take) { m_on_code = std::move(take); }

void fzn_pair_view::set_intro(const QString &words)
{
	m_intro->setText(words);
	m_intro->setVisible(!words.isEmpty());
}

void fzn_pair_view::set_where(const QString &words)
{
	m_where = words.isEmpty() ? tr("the code shown under \"Make a code\" on your other host") : words;
}

void fzn_pair_view::set_scan_for(int ms) { m_scan_bound->setInterval(ms > 0 ? ms : SCAN_FOR_MS); }

void fzn_pair_view::ask_from_threads(bool safe) { m_ask_threads = safe; }

bool fzn_pair_view::busy() const { return !m_jobs.isEmpty(); }

/* WHILE THE NODE ASKS, the code stays as typed and no second one is taken. */
void fzn_pair_view::asking(bool on)
{
	m_join->setEnabled(!on);
	m_code->setReadOnly(on);
}

/* ---- asked off the window's thread, sec 2042 (the shape of sec 2030) ----- */

/*
 * ASKED ON A THREAD, ANSWERED BY A QUEUED CALL (the holder, 2026-12-06: lock
 * the window only for short work that cannot normally fail; netcfgd's 10.1104):
 * `work` runs on a thread of its own with a client of its own on the view's
 * ask, touches no widget, and gives back what the window does with what it
 * found, posted to the view and run from its event loop. Whether a thread
 * could be started.
 */
bool fzn_pair_view::run(const QString &key, work_fn work)
{
	auto j = std::make_shared<job>();
	auto rpc = std::make_shared<fzn_gui_rpc>();
	std::shared_ptr<life> alive = m_life;
	std::shared_ptr<hand> handed;

	j->key = key;
	fzn_gui_rpc_init(rpc.get(), m_ask, m_ask_ctx);
	/* A PROGRAM'S OWN ASK, unless it said it may be called on these
	 * threads: each line is handed to the window and asked there, the job
	 * waiting for it as for the node. On the node's socket the client asks
	 * it itself, and the callback is not called at all. */
	if (m_ask && !m_ask_threads && !rpc->c.node_socket[0]) {
		handed = std::make_shared<hand>();
		handed->ask = m_ask;
		handed->ctx = m_ask_ctx;
		handed->alive = alive;
		handed->j = j;
		rpc->c.answer = window_answer;
		rpc->c.answer_ctx = handed.get();
	}
	m_jobs.insert(key, j);
	try {
		std::thread([j, rpc, alive, handed, work]() {
			std::function<void()> land;
			try {
				land = work(rpc.get());
			} catch (...) {
				land = nullptr; /* said as failed where it lands */
			}
			std::lock_guard<std::mutex> hold(alive->lock);
			if (fzn_pair_view *v = alive->view)
				QMetaObject::invokeMethod(
				        v, [v, j, land]() { v->landed(j, land); }, Qt::QueuedConnection);
		}).detach();
	} catch (...) {
		m_jobs.remove(key);
		return false;
	}
	return true;
}

/* A LINE ASKED ON THE WINDOW'S THREAD for a job: posted there, and waited for
 * here until it is answered, the job is stopped, or the view is gone. */
int fzn_pair_view::window_answer(void *ctx, const char *verb, const char *arg, size_t arg_len, uint8_t *reply,
                                 size_t reply_cap, size_t *reply_len)
{
	struct waited {
		std::mutex lock;
		std::condition_variable cv;
		bool done = false;
		std::vector<char> out;
	};
	auto *h = static_cast<hand *>(ctx);
	auto w = std::make_shared<waited>();
	char line[FZN_RPC_REPLY_MAX];
	const int n = arg_len ? snprintf(line, sizeof line, "%s %.*s", verb, (int)arg_len, arg)
	                      : snprintf(line, sizeof line, "%s", verb);

	if (n < 0 || (size_t)n >= sizeof line)
		return FZN_RPC_ERR_MALFORMED;
	{
		std::lock_guard<std::mutex> hold(h->alive->lock);
		fzn_pair_view *v = h->alive->view;
		if (!v)
			return FZN_RPC_ERR_SEND_FAILED;
		const std::string asked(line);
		const std::shared_ptr<job> j = h->j;
		const fzn_notebook_view_ask_t ask = h->ask;
		void *const ask_ctx = h->ctx;
		QMetaObject::invokeMethod(
		        v,
		        [w, j, ask, ask_ctx, asked, reply_cap]() {
			        std::vector<char> got(reply_cap);
			        /* STOPPED BEFORE IT WAS ASKED: not asked at all. */
			        const size_t len = j->stop ? 0 : ask(ask_ctx, asked.c_str(), got.data(), reply_cap);

			        got.resize(qMin(len, reply_cap));
			        std::lock_guard<std::mutex> hold(w->lock);
			        w->out = std::move(got);
			        w->done = true;
			        w->cv.notify_all();
		        },
		        Qt::QueuedConnection);
	}
	for (;;) {
		{
			std::unique_lock<std::mutex> hold(w->lock);
			if (w->cv.wait_for(hold, std::chrono::milliseconds(50), [&]() { return w->done; }))
				break;
		}
		if (h->j->stop)
			return FZN_RPC_ERR_SEND_FAILED;
		std::lock_guard<std::mutex> hold(h->alive->lock);
		if (!h->alive->view)
			return FZN_RPC_ERR_SEND_FAILED;
	}
	std::lock_guard<std::mutex> hold(w->lock);
	size_t got = w->out.size();
	if (!got)
		return FZN_RPC_ERR_SEND_FAILED;
	memcpy(reply, w->out.data(), got);
	while (got && (reply[got - 1] == '\n' || reply[got - 1] == '\r'))
		got--;
	*reply_len = got;
	return FZN_RPC_OK;
}

/* WHAT A JOB FOUND, on the window's thread: dropped where the job was stopped
 * or another took its key. */
void fzn_pair_view::landed(const std::shared_ptr<job> &j, const std::function<void()> &land)
{
	if (j->stop || m_jobs.value(j->key) != j)
		return;
	m_jobs.remove(j->key);
	if (land) {
		land();
		return;
	}
	/* NOTHING CAME BACK: the work threw. A code handed over is to be tried
	 * again; a look is made again by the next tick. */
	if (j->key == JOB_BEGIN) {
		asking(false);
		m_status->setText(tr("The code could not be handed to this host's node. Try again."));
	}
}

/* ---- joining ------------------------------------------------------------- */

/* A CODE OF THE APP'S OWN KIND, sec 2042: offered to it before the view looks
 * at the code at all; whether it took it. */
bool fzn_pair_view::offered(const QByteArray &code)
{
	if (!m_on_code || code.isEmpty() || !m_on_code(code))
		return false;
	m_status->clear();
	return true;
}

bool fzn_pair_view::join(const QString &code)
{
	const QByteArray text = code.trimmed().toLatin1();

	if (offered(text)) {
		m_code->clear();
		return true;
	}
	/* A JOIN UNDER WAY takes no second code. */
	if (joining())
		return false;
	/* THE SHAPE SAID AT ONCE, nothing asked: a code that cannot be one
	 * needs no thread to be refused. */
	if (!text.startsWith(FZN_INVITE_TEXT_PREFIX)) {
		m_status->setText(tr("That is not a join code (FZI1:...). Type %1.").arg(m_where));
		return false;
	}
	/* ITS NAME GOES BEFORE THE CODE, so that whoever made the code hears of it by name. */
	const QByteArray name = m_name_on ? m_name->text().trimmed().toUtf8() : QByteArray();
	const bool name_typed = m_name->isModified();

	if (name.size() > NAME_BYTES_MAX) {
		m_status->setText(tr("A device's name is at most %1 bytes; that one is %2.").arg(NAME_BYTES_MAX).arg(name.size()));
		return false;
	}
	const bool begun = run(JOB_BEGIN, [this, text, name, name_typed](fzn_gui_rpc *rpc) -> std::function<void()> {
		uint8_t before[32];
		int over = 0;
		/* NAMED FIRST: the node may join and start again as soon as it has the code, and a name
		 * set before is kept over that. One it has already gives way only to one typed here. Not
		 * named is no reason not to join: it can be named after. */
		if (!name.isEmpty()) {
			fzn_rpc_config_get_resp_t own;

			memset(&own, 0, sizeof own);
			if (name_typed || fzn_rpc_config_get(&rpc->c, NAME_KEY, NAME_KEY_LEN, &own) != FZN_RPC_OK || !own.set_at)
				(void)fzn_rpc_config_set(&rpc->c, NAME_KEY, NAME_KEY_LEN, name.constData(), (size_t)name.size(),
				                         nullptr, 0, nullptr);
		}
		const int rc = fzn_rpc_device_join_begin_over(&rpc->c, text.constData(), (size_t)text.size(), before, &over);
		QString why = rc == FZN_RPC_OK ? QString() : failed_words(rpc);
		/* A CODE CUT SHORT as it was copied, sec 2208: the node reads no invite in it. */
		if (why.contains(QStringLiteral("not an invite")) || why.contains(QStringLiteral("path is absolute")))
			why = tr("That code is not whole. Copy it again from its first letter to its last.");
		std::array<uint8_t, 32> kept;

		memcpy(kept.data(), before, 32);
		/* `this` touched only by what lands, on the window's thread. */
		return [this, text, rc, why, kept, over]() {
			if (rc != FZN_RPC_OK) {
				asking(false);
				m_status->setText(why);
				return;
			}
			memcpy(m_keys->before, kept.data(), 32);
			m_keys->code = text;
			m_join_looks = JOIN_LOOKS;
			m_join_timer->start();
			/* ANOTHER WAS ASKED BY, from another window or a file put here. */
			m_status->setText(over ? tr("Asking the code's host. This can take a few minutes. Another code was being "
			                            "asked by here, and this one has taken its place.")
			                       : tr("Asking the code's host. This can take a few minutes."));
		};
	});
	if (!begun) {
		m_status->setText(tr("The code could not be handed to this host's node. Try again."));
		return false;
	}
	asking(true);
	m_status->setText(tr("Handing the code to this host's node..."));
	return true;
}

bool fzn_pair_view::poll_join()
{
	if (!m_join_looks)
		return false;
	/* ONE LOOK AT A TIME: a node slow to answer is not asked again over it. */
	if (m_jobs.contains(JOB_LOOK))
		return false;
	const std::array<uint8_t, 32> before = [this]() {
		std::array<uint8_t, 32> b;
		memcpy(b.data(), m_keys->before, 32);
		return b;
	}();
	const QByteArray code = m_keys->code;
	return run(JOB_LOOK, [this, before, code](fzn_gui_rpc *rpc) -> std::function<void()> {
		uint8_t host[32], user[32];
		int joined = 0, state = FZN_RPC_JOIN_ASKING;
		char why[FZN_RPC_JOIN_WHY_MAX + 1];

		(void)fzn_rpc_device_joined(&rpc->c, before.data(), &joined);
		/* JOINED ONCE THE KEYS ARE READ: a node starting again under its
		 * new user may answer one look and not the next, which is still
		 * asking. */
		if (joined && fzn_rpc_identity(&rpc->c, host, user) == FZN_RPC_OK) {
			const QString u = hex_words(user), h = hex_words(host);

			return [this, u, h]() { seen_joined(u, h); };
		}
		/* HOW THE JOIN STANDS, one `get join` read for both: refused by the
		 * code's host (sec 2035), said at once in its words, where the person
		 * waited the node's minutes for "did not answer"; otherwise the node
		 * stopped asking (sec 2042) -- idle or unanswered -- and this host
		 * still serves as before when looked at once more, the node having
		 * perhaps joined and started again between the two. A node that
		 * cannot say goes on being looked at. */
		if (fzn_rpc_device_join_how(&rpc->c, code.constData(), (size_t)code.size(), &state, why) != FZN_RPC_OK)
			state = FZN_RPC_JOIN_ASKING;
		/* ANOTHER CODE HAS ITS PLACE, sec 2189: what the node asks now is not this. */
		if (state == FZN_RPC_JOIN_REPLACED)
			return [this]() { replaced(); };
		if (state == FZN_RPC_JOIN_REFUSED) {
			const QString words = QString::fromUtf8(why);

			return [this, words]() { refused(words); };
		}
		if (state != FZN_RPC_JOIN_ASKING) {
			joined = 0;
			(void)fzn_rpc_device_joined(&rpc->c, before.data(), &joined);
			if (joined && fzn_rpc_identity(&rpc->c, host, user) == FZN_RPC_OK) {
				const QString u = hex_words(user), h = hex_words(host);

				return [this, u, h]() { seen_joined(u, h); };
			}
			if (!joined)
				return [this]() { given_up(); };
		}
		return [this]() { looked(); };
	});
}

/* A LOOK THAT FOUND THE NODE STILL ASKING: one fewer left. */
void fzn_pair_view::looked()
{
	if (!m_join_looks)
		return;
	if (--m_join_looks == 0)
		given_up();
	else if (m_join_looks == JOIN_LOOKS - JOIN_LOOKS_PATIENT)
		m_status->setText(tr("Still asking the code's host. Is this device on a network that reaches it?"));
}

void fzn_pair_view::given_up()
{
	m_join_looks = 0;
	m_keys->code.clear();
	m_join_timer->stop();
	asking(false);
	m_status->setText(tr("The code's host did not answer. Make a new code there and try again."));
}

/* REFUSED BY THE CODE'S HOST, sec 2035: its reason and what to do, and
 * nothing more asked. */
void fzn_pair_view::refused(const QString &why)
{
	if (!m_join_looks)
		return;
	m_join_looks = 0;
	m_keys->code.clear();
	m_join_timer->stop();
	asking(false);
	m_status->setText(tr("The code's host would not let this device in: %1.").arg(why));
}

/* ANOTHER CODE WAS GIVEN to this host's node since, sec 2189, elsewhere than here. */
void fzn_pair_view::replaced()
{
	if (!m_join_looks)
		return;
	m_join_looks = 0;
	m_keys->code.clear();
	m_join_timer->stop();
	asking(false);
	m_status->setText(tr("Another code was given to this device meanwhile, from elsewhere, and is asked by now."));
}

void fzn_pair_view::seen_joined(const QString &user, const QString &host)
{
	if (!m_join_looks)
		return;
	m_join_looks = 0;
	m_keys->code.clear();
	m_join_timer->stop();
	asking(false);
	m_code->clear();
	m_keys->user = user;
	m_keys->host = host;
	m_status->setText(tr("This device is one of your hosts now."));
	if (m_joined)
		m_joined(m_keys->user, m_keys->host);
}

bool fzn_pair_view::joining() const { return m_join_looks != 0 || m_jobs.contains(JOB_BEGIN); }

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
	if (joining() || frame.isNull())
		return false;
	const QByteArray text = m_reader->read(frame, FZN_INVITE_TEXT_MAX + 64u);
	if (text.isEmpty())
		return false;
	if (offered(text))
		return true;
	if (!text.startsWith(FZN_INVITE_TEXT_PREFIX)) {
		m_status->setText(tr("That code is not a join code. Scan %1.").arg(m_where));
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
	m_scan_bound->start();
	m_scan_camera->setText(tr("Stop the camera"));
	m_status->setText(tr("Point the camera at the code on your other host."));
	return true;
}

void fzn_pair_view::stop_camera()
{
	m_scan_bound->stop();
	m_camera->stop();
	m_scan_camera->setText(tr("Scan with the camera"));
}

bool fzn_pair_view::camera_running() const { return m_camera->running(); }

fzn_camera_feed *fzn_pair_view::camera() const { return m_camera; }

bool fzn_pair_view::scan_file(const QString &path)
{
	/* THE FILE MAY BE ONE SOMEBODY SENT: read as those are, sec 2196. */
	const QImage picture = fzn_picture_chosen(path, QSize(4096, 4096));

	if (picture.isNull()) {
		m_status->setText(tr("That file is not a picture this program can read."));
		return false;
	}
	if (joining())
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
