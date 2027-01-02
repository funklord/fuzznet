/*
 * gui/metered_feed.h -- an Android phone's word of what its connection costs, told to the node,
 * sec 2400.
 *
 * Android lets no program ask a network manager on a bus: ConnectivityManager says it, to an
 * application with ACCESS_NETWORK_STATE. So the one that runs the node asks every half minute, and
 * as it comes to the front, and tells the node when the word is another; the node keeps it. On
 * any other system it does nothing, fuzznetd asking for itself.
 *
 * ASKED AND NOT LISTENED FOR: a listener is a class of Java in every face's build, for half a
 * minute's sooner word. Half a minute of a large file on mobile data is the cost.
 *
 * Make one beside the program's first window, for as long as the node runs. Header-only, with no
 * Q_OBJECT.
 */
#ifndef FZN_GUI_METERED_FEED_H
#define FZN_GUI_METERED_FEED_H

#include "rpc_ask.h"

#include <QGuiApplication>
#include <QObject>
#include <QTimer>

#include <functional>

#ifdef Q_OS_ANDROID
#include <QCoreApplication>
#include <QJniEnvironment>
#include <QJniObject>
#endif

#define FZN_METERED_FEED_MS 30000

class fzn_metered_feed : public QObject {
public:
	typedef std::function<fzn_rpc_metered_word_t()> says_t;

	/* `says` what the system says, this phone's unless given: a test's. */
	fzn_metered_feed(QObject *owner, fzn_notebook_view_ask_t ask, void *ask_ctx, says_t says = says_t())
	    : QObject(owner), m_says(std::move(says))
	{
		fzn_gui_rpc_init(&m_rpc, ask, ask_ctx);
#ifdef Q_OS_ANDROID
		if (!m_says)
			m_says = phone_says;
#endif
		if (!m_says)
			return;
		connect(&m_timer, &QTimer::timeout, this, [this]() { look(); });
		connect(qGuiApp, &QGuiApplication::applicationStateChanged, this, [this](Qt::ApplicationState) { look(); });
		m_timer.start(FZN_METERED_FEED_MS);
		QTimer::singleShot(0, this, [this]() { look(); });
	}

	bool running() const { return m_timer.isActive(); }

	/* ASKED NOW, and the node told where it is another word than it last took. */
	void look()
	{
		const fzn_rpc_metered_word_t word = m_says ? m_says() : FZN_RPC_METERED_UNKNOWN;

		if (!m_says || (m_told && word == m_word) || fzn_rpc_metered_say(&m_rpc.c, word) != FZN_RPC_OK)
			return;
		m_told = true;
		m_word = word;
	}

private:
#ifdef Q_OS_ANDROID
	static fzn_rpc_metered_word_t phone_says()
	{
		QJniObject context = QNativeInterface::QAndroidApplication::context();
		const QJniObject networks =
		        context.isValid() ? context.callObjectMethod("getSystemService", "(Ljava/lang/String;)Ljava/lang/Object;",
		                                                     QJniObject::fromString(QStringLiteral("connectivity"))
		                                                             .object<jstring>())
		                          : QJniObject();
		QJniEnvironment env;

		/* WITH NO NETWORK AT ALL Android says metered, of nothing: not known. */
		if (!networks.isValid()
		    || !networks.callObjectMethod("getActiveNetwork", "()Landroid/net/Network;").isValid()) {
			(void)env.checkAndClearExceptions();
			return FZN_RPC_METERED_UNKNOWN;
		}
		const bool metered = networks.callMethod<jboolean>("isActiveNetworkMetered", "()Z");

		/* REFUSED, by a manifest without ACCESS_NETWORK_STATE: not known. */
		if (env.checkAndClearExceptions())
			return FZN_RPC_METERED_UNKNOWN;
		return metered ? FZN_RPC_METERED_PAID : FZN_RPC_METERED_FREE;
	}
#endif

	fzn_gui_rpc m_rpc;
	says_t m_says;
	QTimer m_timer;
	bool m_told = false;
	fzn_rpc_metered_word_t m_word = FZN_RPC_METERED_UNKNOWN;
};

#endif
