/*
 * A VOICE MESSAGE, recorded from this device's microphone and played on its
 * speaker: fuzznet sec 1768. The file is Opus in Ogg (`media/voice.h`), about
 * 180 KB a minute, its packets made and read by the call's codec
 * (`gui/call_opus.h`).
 *
 * WHERE THERE IS NO SUCH THING -- a build without FFmpeg or Qt Multimedia, a
 * device with no microphone -- `can_record` says so and nothing offers it.
 *
 * PLAYED ONLY IF IT IS ONE: the bytes are somebody else's, so they are read by
 * our own reader and given to the Opus decoder alone, never to a player that
 * opens whatever it is handed.
 *
 * TEST SEAM: `set_test_io` replaces both devices, and `tick` is public for it.
 * NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_VOICE_MESSAGE_H
#define FZN_GUI_VOICE_MESSAGE_H

extern "C" {
#include "../media/voice.h"
}

#include <QByteArray>
#include <QString>

#include <functional>
#include <stddef.h>
#include <stdint.h>

class QIODevice;
class QObject;
class QTimer;
struct fzn_call_opus;

/* The longest recorded: five minutes. */
#define FZN_VOICE_SECONDS_MAX 300
class fzn_voice_message {
public:
	fzn_voice_message();
	~fzn_voice_message();

	/* NEITHER BEFORE THE SYSTEM'S SOUND IS READY, which the first ask begins and
	 * does not wait for (gui/media_ready.h, sec 2208): `when_ready` calls `then`
	 * once it is, on the window's thread, unless `context` has gone. */
	bool can_record() const;
	bool can_play() const;
	static bool ready();
	static void when_ready(QObject *context, std::function<void()> then);

	/* RECORD, until `finish` or `discard`: false, `trouble` saying why. Where
	 * the person has not yet said whether this may hear them, they are asked,
	 * and it begins once they allow it. */
	bool record();
	bool recording() const { return m_recording; }
	int seconds() const;
	/* THE FILE recorded, empty for one under half a second or that failed. */
	QByteArray finish();
	void discard();

	/* PLAY `file`: false where it is no voice message or nothing plays here.
	 * Playing another, or recording, stops it. */
	bool play(const QByteArray &file);
	bool playing() const { return m_playing; }
	void stop();

	QString trouble() const { return m_trouble; }
	/* WHETHER THE TROUBLE IS A REFUSAL: the platform does not let this
	 * program use the microphone, which the person can change where the
	 * host offers a way (allow_way.h). */
	bool refused() const { return m_refused; }
	/* TOLD when the second shown changes, when a recording is as long as it may
	 * be, and when what was played ends. */
	void on_change(std::function<void()> told) { m_told = std::move(told); }

	typedef std::function<size_t(int16_t *pcm, size_t cap)> source_fn;
	typedef std::function<void(const int16_t *pcm, size_t n)> sink_fn;
	void set_test_io(source_fn source, sink_fn sink);
	/* A REFUSAL AS THE PLATFORM GIVES ONE, for a test: no platform here asks. */
	void set_test_refused(bool refused) { m_test_refused = refused; }
	void tick();

private:
	bool open_source();
	bool open_sink();
	void close_devices();
	void record_tick();
	void play_tick();

	source_fn m_test_source;
	sink_fn m_test_sink;
	std::function<void()> m_told;
	QString m_trouble;
	bool m_refused = false, m_test_refused = false;
	QTimer *m_timer;
	fzn_call_opus *m_opus = nullptr;
	fzn_voice_writer_t *m_writer;
	fzn_voice_reader_t m_reader;
	QByteArray m_file;
	QObject *m_device = nullptr;
	QIODevice *m_io = nullptr;
	int m_factor = 0, m_channels = 0, m_said = -1;
	bool m_recording = false, m_playing = false, m_full = false;
	uint64_t m_samples = 0, m_skip = 0;
	int16_t m_pending[960];
	size_t m_pending_n = 0;
	QByteArray m_wide; /* for the speaker, not yet taken by it */
};

#endif
