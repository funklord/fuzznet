/*
 * A call's sound on this device's microphone and speaker: fuzznet sec 1236,
 * step 3 of taking a call's media into fuzznet (secs 1234, 1235), moved
 * from fuzzypickles' call_audio.
 *
 * Every 20 ms, while a call is carried, what the microphone gave goes out
 * and what arrived is played -- through `local/call_sound.h`, which does
 * everything but the devices. OPUS AT 48 kHz where the build has FFmpeg
 * (gui/call_opus.h, sec 1254) and both devices take a multiple of 48 kHz,
 * as fuzzypickles' call did; 8 kHz mono mu-law otherwise. A device that
 * cannot run at the rate is run at its own when that is a whole multiple,
 * averaged down and repeated up, and stereo is folded to mono. With the microphone
 * refused (a phone's permission) only the speaker opens: the other end is
 * still heard; allowed later, in the phone's settings, it is opened at the
 * next look (`look_again`, sec 2100) -- looked at, never asked again.
 *
 * ON A THREAD OF ITS OWN (sec 2100): capture, sending and playing run on
 * the call's sound thread, with its own client handle on the host's ask
 * callback (sec 2090), so whatever holds the window's thread -- a camera
 * waiting for a surface, a long layout -- does not hold the call. The
 * window is only told: `trouble`, `quality` and `frames_sent` are read
 * from what the thread last said, and log lines come to `on_log` on the
 * window's thread. THE HOST'S ASK IS THEREFORE CALLED FROM THAT THREAD:
 * the socket's ask is; an ask of a host's own must be too.
 *
 * ON ANDROID, A CALL'S SOUND (sec 2100): the phone is put in communication
 * mode for the call, the microphone opened with the voice-communication
 * preset (the platform's echo canceller) and the speaker with the voice-
 * communication usage (the call's volume, the earpiece), through AAudio
 * where the phone has it, Qt's devices otherwise; `set_speaker` chooses
 * the loudspeaker or the earpiece (a headset where one is). Elsewhere
 * there is no such choice, and `can_choose_speaker` says so.
 *
 * A DEVICE TAKEN AWAY MID-CALL (sec 2105) -- the phone's own telephone
 * call answered, headphones put in -- is looked at once a second on the
 * sound's thread and opened again until it opens, at the call's codec;
 * meanwhile silence goes out and the other end is told this end is away.
 * So, too, for as long as the phone is in a telephone call (sec 2110),
 * read from its AudioManager's mode, whether or not it took the devices.
 *
 * Through Qt 6 Multimedia, built only where it is (FZN_CAMERA_ON, which
 * says the build has it); elsewhere `trouble` says why there is no sound.
 * TEST SEAM: `set_test_io` replaces both devices with functions, in any
 * build, so a test with no sound card drives the whole path through the
 * node; `tick` is public for it, and such a call runs on the test's thread
 * unless `set_test_thread` asks for the sound's own. `set_test_permission`
 * and `set_test_route` stand for the phone's microphone permission and its
 * speaker choice, `set_test_devices` for a device stopping and opening.
 *
 * NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_CALL_AUDIO_H
#define FZN_GUI_CALL_AUDIO_H

#include "notebook_view.h"

#include <QString>

#include <functional>
#include <stddef.h>
#include <stdint.h>

#include <QVector>

#include "../local/call_sound.h"

class QObject;
class QThread;
struct fzn_call_audio_engine;

class fzn_call_audio {
public:
	fzn_call_audio(fzn_notebook_view_ask_t ask, void *ask_ctx);
	~fzn_call_audio();
	fzn_call_audio(const fzn_call_audio &) = delete;
	fzn_call_audio &operator=(const fzn_call_audio &) = delete;

	/* Carry the sound of call `id` (16 hex); stop. Running for it already
	 * is a no-op but for `look_again`. MUTED from its first turn, or not.
	 * Whether it started. */
	bool start(const QString &id, bool muted = false);
	void stop();
	bool running() const { return !m_id.isEmpty(); }
	QString id() const { return m_id; }
	/* Why there is no sound, or empty. */
	QString trouble() const;

	/* A MICROPHONE REFUSED, LOOKED AT AGAIN (sec 2100): where the call's
	 * trouble is a refusal and the permission is there now -- allowed in
	 * the phone's settings during the call -- the devices are opened
	 * again. Looked at, never asked for. A host calls it at each refresh. */
	void look_again();

	/* Muted, silence goes out in place of the microphone: the frames go
	 * on, so the other end's reports and the round trip do too. */
	void set_muted(bool muted);
	bool muted() const;
	/* How this end is heard, as the other end last reported it; empty
	 * until it has. */
	QString quality() const;
	/* EACH ONE HEARD in the call, by the number their frames carry, 0 the
	 * caller: who speaks now, who is muted, whose phone has their sound (sec
	 * 2350). Of this end itself, whether its microphone hears it speak. */
	QVector<fzn_call_heard_t> heard() const;
	bool speaking() const;
	/* SOMEBODY LOSES this end's sound: each frame is said twice from now on
	 * (sec 1793). Of a call of two it is found out here; of several, where
	 * each has a way of their own, the host says it. */
	void set_lossy();
	uint32_t frames_sent() const;

	/* A DEVICE TAKEN AWAY BY THE SYSTEM (sec 2105) -- a telephone call
	 * answered, headphones put in: noticed once a second and opened again
	 * until it opens, the call's codec kept. AWAY while this end's sound
	 * is gone, or the phone is in a telephone call (sec 2110), said to the
	 * other end; OTHER_AWAY while the other end says
	 * its own is. */
	bool away() const;
	bool other_away() const;

	/* WHAT THE CALL CARRIES: "Opus" or "mu-law", as of start. */
	QString codec() const;

	/* THE LOUDSPEAKER OR THE EARPIECE (a headset where one is), where the
	 * device has the choice: a phone with an earpiece or a headset beside
	 * its loudspeaker -- not a tablet or an emulator, which offer the
	 * loudspeaker alone (sec 2112), nor a desktop. Kept across calls until
	 * changed; applied as a call starts and at once during one. */
	bool can_choose_speaker() const;
	void set_speaker(bool loud);
	bool speaker() const { return m_loud; }

	/* A LINE FOR THE HOST'S LOG, on the window's thread: what the sound
	 * did that a person would not see -- its thread, the phone's voice
	 * streams or why not, the microphone opened late. */
	void on_log(std::function<void(const QString &line)> told) { m_log_told = told; }
	/* THE CALL OVER AT THE NODE (sec 2109): its frames refused because the
	 * call ended, the sound's thread stops by itself -- devices closed,
	 * timer stopped, logged once -- and this is stopped on the window's
	 * thread, the phone's mode put back, and `told` called there, for the
	 * host to refresh. A window held meanwhile no longer holds the call's
	 * microphone open. */
	void on_over(std::function<void()> told) { m_over_told = told; }

	using source_fn = std::function<size_t(int16_t *pcm, size_t cap)>;
	using sink_fn = std::function<void(const int16_t *pcm, size_t n)>;
	/* Mono both ways at `rate`, in place of the devices: 8000 for mu-law,
	 * 48000 for Opus where the build has it. */
	void set_test_io(source_fn source, sink_fn sink, int rate = 8000);
	/* A test's first line: every one made from here on has a microphone
	 * that says nothing and a speaker that drops it, until `set_test_io`
	 * says otherwise. A view that finds a call up starts its sound as it is
	 * made, before anybody can reach it to say so. */
	static void set_test_no_devices();
	/* Whether this one's devices are a test's. */
	bool is_test() const { return m_test_source || m_test_sink; }
	/* A test's call on the sound's own thread and 20 ms timer, as a
	 * device's is, rather than on the test's `tick`. */
	void set_test_thread(bool own) { m_test_thread = own; }
	/* A TEST'S DEVICE STOPPING (sec 2105): `alive(input)` says whether the
	 * microphone (true) or the speaker still runs, looked at once a second
	 * as a device's state is; `reopen(input)`, asked at each opening again,
	 * whether it opened. */
	void set_test_devices(std::function<bool(bool input)> alive, std::function<bool(bool input)> reopen)
	{
		m_test_alive = alive;
		m_test_reopen = reopen;
	}
	/* WHETHER THE PHONE IS IN A TELEPHONE CALL (sec 2110), in place of its
	 * AudioManager's mode, read once a second as the devices are. */
	void set_test_phone_call(std::function<bool()> in_call) { m_test_phone_call = in_call; }
	/* Whether the microphone is allowed, in place of the phone's answer. */
	void set_test_permission(std::function<bool()> allowed) { m_test_permission = allowed; }
	/* Where the sound goes, in place of the phone's: told `loud`, whether
	 * it went. Makes the choice one this device has, unless `two_ways`
	 * says the device offers a loudspeaker alone now (sec 2112). */
	void set_test_route(std::function<bool(bool loud)> route) { m_test_route = route; }
	void set_test_speaker_ways(std::function<bool()> two_ways) { m_test_two_ways = two_ways; }
	/* One 20 ms turn, at `now_ms`: the timer's, public for a test. Refused
	 * while the call runs on the sound's own thread. */
	void tick(uint64_t now_ms);

private:
	bool microphone_allowed() const;
	void reopen();
	void route();
	void log(const QString &line);

	fzn_notebook_view_ask_t m_ask;
	void *m_ask_ctx;
	/* THE CALL'S SOUND, and the thread it runs on where it has one. The
	 * engine stays after `stop`, so what it last said is read until the
	 * next call; the thread does not. */
	struct fzn_call_audio_engine *m_engine = nullptr;
	QThread *m_thread = nullptr;
	QObject *m_on_thread = nullptr;
	QString m_id, m_trouble;
	/* A REFUSAL STANDS: the microphone not allowed when last looked at. */
	bool m_refused = false;
	bool m_loud = false;
	/* WHAT A PERMISSION'S ANSWER AND THE THREAD'S LOG LINES ARE TOLD
	 * THROUGH, on the window's thread, gone with this: an answer arriving
	 * after it is not delivered to it. */
	QObject *m_life;
	std::function<void(const QString &)> m_log_told;
	std::function<void()> m_over_told;
	source_fn m_test_source;
	sink_fn m_test_sink;
	int m_test_rate = 8000;
	bool m_test_thread = false;
	std::function<bool()> m_test_permission;
	std::function<bool(bool)> m_test_route;
	std::function<bool(bool)> m_test_alive, m_test_reopen;
	std::function<bool()> m_test_phone_call, m_test_two_ways;
	/* THE CHOICE OF SPEAKER LAST SAID TO THE LOG: -1 never, 0 none, 1 two ways. */
	mutable int m_two_ways_said = -1;
};

#endif /* FZN_GUI_CALL_AUDIO_H */
