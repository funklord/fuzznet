/*
 * gui/media_ready.h -- Qt Multimedia made ready off the window's thread, sec 2208.
 *
 * The first question asked of it, whatever it is, loads its plugin, and the plugin tries each
 * way of decoding pictures the machine might have: 2.6 to 9 s on a desktop whose graphics card
 * answers slowly. "Is there a microphone?" was asked on the window's thread as the first
 * conversation of a run opened, and the window stood still so long, on the day somebody first
 * saw it.
 *
 * ONLY THE PLUGIN is loaded on the other thread, by a question about file kinds, which makes no
 * device. The sound devices are asked for on the window's thread afterwards, in a millisecond:
 * made elsewhere, PulseAudio's timers belong to a thread that has ended.
 *
 * Begun once in a program. One that ends meanwhile waits for it, its windows gone. Without Qt
 * Multimedia (FZN_CAMERA_ON) there is nothing to load, and all is ready.
 */
#ifndef FZN_GUI_MEDIA_READY_H
#define FZN_GUI_MEDIA_READY_H

#include <functional>

#ifdef FZN_CAMERA_ON

#include <QCoreApplication>
#include <QMediaFormat>
#include <QObject>
#include <QThread>

#include <atomic>

struct fzn_media_load {
	QThread *thread = nullptr;
	std::atomic<bool> done{ false };
};

inline fzn_media_load &fzn_media_loading()
{
	static fzn_media_load load;
	return load;
}

/* Whether it may be asked without a wait; the load begun where it was not. */
inline bool fzn_media_ready()
{
	fzn_media_load &load = fzn_media_loading();

	if (!load.thread && QCoreApplication::instance()) {
		load.thread = QThread::create([]() {
			(void)QMediaFormat().supportedFileFormats(QMediaFormat::Decode);
			fzn_media_loading().done = true;
		});
		load.thread->setObjectName(QStringLiteral("media load"));
		qAddPostRoutine([]() { fzn_media_loading().thread->wait(); });
		load.thread->start(QThread::LowPriority);
	}
	return load.done;
}

/* `then` ON THE WINDOW'S THREAD once it is ready: now where it is, and never where
 * `context` has gone by then. */
inline void fzn_media_when_ready(QObject *context, std::function<void()> then)
{
	if (fzn_media_ready())
		then();
	else if (QThread *thread = fzn_media_loading().thread)
		QObject::connect(thread, &QThread::finished, context, then, Qt::QueuedConnection);
}

#else

class QObject;

inline bool fzn_media_ready() { return true; }
inline void fzn_media_when_ready(QObject *, std::function<void()> then) { then(); }

#endif
#endif
