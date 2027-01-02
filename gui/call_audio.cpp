/* A call's sound on this device: call_audio.h, fuzznet secs 1236, 2100. */
#include "call_audio.h"
#include "audio_device.h"
#include "media_ready.h"
#include "call_opus.h"
#include "rpc_ask.h"

extern "C" {
#include "../local/call_sound.h"
}

#include <QByteArray>
#include <QDateTime>
#include <QIODevice>
#include <QMetaObject>
#include <QObject>
#include <QThread>
#include <QTimer>
#include <QVector>

#include <atomic>
#include <mutex>
#include <vector>

#ifdef FZN_CAMERA_ON
#include <QAudioDevice>
#include <QAudioFormat>
#include <QAudioSink>
#include <QAudioSource>
#include <QCoreApplication>
#include <QMediaDevices>
#if QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
#include <QPermissions>
#endif
#endif

/* THE PHONE'S CALL SOUND, sec 2100: Android only, and only where the
 * build has Qt Multimedia (its devices are the fallback). Qt 6.12's own
 * QAudioSource records with the voice-recognition preset and its
 * QAudioSink plays as media, with no public way to say otherwise -- so
 * AAudio is asked directly, and the AudioManager through JNI. */
#if defined(Q_OS_ANDROID) && defined(FZN_CAMERA_ON)
#define FZN_CALL_VOICE_STREAMS 1
#include <QJniEnvironment>
#include <QJniObject>
#include <QtCore/qcoreapplication_platform.h>
#include <aaudio/AAudio.h>
#include <dlfcn.h>
#endif

static uint64_t clock_ms() { return (uint64_t)QDateTime::currentMSecsSinceEpoch(); }

#ifdef FZN_CALL_VOICE_STREAMS
/* AAUDIO, LOOKED UP AT RUN TIME rather than linked: a host's build file
 * then needs nothing new, and a phone before Android 9 (no usage or preset
 * to set) keeps Qt's devices. */
struct voice_api {
	decltype(&AAudio_createStreamBuilder) create_builder;
	decltype(&AAudioStreamBuilder_setDirection) set_direction;
	decltype(&AAudioStreamBuilder_setSampleRate) set_rate;
	decltype(&AAudioStreamBuilder_setChannelCount) set_channels;
	decltype(&AAudioStreamBuilder_setFormat) set_format;
	decltype(&AAudioStreamBuilder_setSharingMode) set_sharing;
	/* SPELLED OUT, not decltype: Android 9's, refused by name in a build
	 * for an older platform. */
	void (*set_usage)(AAudioStreamBuilder *, aaudio_usage_t);
	void (*set_content)(AAudioStreamBuilder *, aaudio_content_type_t);
	void (*set_preset)(AAudioStreamBuilder *, aaudio_input_preset_t);
	decltype(&AAudioStreamBuilder_openStream) open;
	decltype(&AAudioStreamBuilder_delete) delete_builder;
	decltype(&AAudioStream_requestStart) start;
	decltype(&AAudioStream_requestStop) stop;
	decltype(&AAudioStream_close) close;
	decltype(&AAudioStream_read) read;
	decltype(&AAudioStream_write) write;
	decltype(&AAudioStream_getSampleRate) rate;
	decltype(&AAudioStream_getChannelCount) channels;
	decltype(&AAudioStream_getState) state;
	decltype(&AAudio_convertResultToText) words;
};

static const voice_api *voice_api_get()
{
	static voice_api api;
	static const bool loaded = []() {
		if (QNativeInterface::QAndroidApplication::sdkVersion() < 28)
			return false;
		void *lib = dlopen("libaaudio.so", RTLD_NOW);
		if (!lib)
			return false;
#define FZN_VOICE_SYM(field, name)                                                   \
	if (!(api.field = reinterpret_cast<decltype(api.field)>(dlsym(lib, #name)))) \
		return false;
		FZN_VOICE_SYM(create_builder, AAudio_createStreamBuilder)
		FZN_VOICE_SYM(set_direction, AAudioStreamBuilder_setDirection)
		FZN_VOICE_SYM(set_rate, AAudioStreamBuilder_setSampleRate)
		FZN_VOICE_SYM(set_channels, AAudioStreamBuilder_setChannelCount)
		FZN_VOICE_SYM(set_format, AAudioStreamBuilder_setFormat)
		FZN_VOICE_SYM(set_sharing, AAudioStreamBuilder_setSharingMode)
		FZN_VOICE_SYM(set_usage, AAudioStreamBuilder_setUsage)
		FZN_VOICE_SYM(set_content, AAudioStreamBuilder_setContentType)
		FZN_VOICE_SYM(set_preset, AAudioStreamBuilder_setInputPreset)
		FZN_VOICE_SYM(open, AAudioStreamBuilder_openStream)
		FZN_VOICE_SYM(delete_builder, AAudioStreamBuilder_delete)
		FZN_VOICE_SYM(start, AAudioStream_requestStart)
		FZN_VOICE_SYM(stop, AAudioStream_requestStop)
		FZN_VOICE_SYM(close, AAudioStream_close)
		FZN_VOICE_SYM(read, AAudioStream_read)
		FZN_VOICE_SYM(write, AAudioStream_write)
		FZN_VOICE_SYM(rate, AAudioStream_getSampleRate)
		FZN_VOICE_SYM(channels, AAudioStream_getChannelCount)
		FZN_VOICE_SYM(state, AAudioStream_getState)
		FZN_VOICE_SYM(words, AAudio_convertResultToText)
#undef FZN_VOICE_SYM
		return true;
	}();
	return loaded ? &api : nullptr;
}

/* ONE VOICE STREAM, started: the microphone with the voice-communication
 * preset, which asks for the platform's echo canceller and noise
 * suppressor; the speaker with the voice-communication usage, which plays
 * at the call's volume and where the call is routed. Mono 16-bit at the
 * call's rate, or a whole multiple of it as the phone gives. NULL, and
 * `why`, where it would not open. */
static AAudioStream *voice_open(const voice_api *a, bool input, int rate, int *factor, int *channels, QString *why)
{
	AAudioStreamBuilder *b = nullptr;
	AAudioStream *s = nullptr;
	aaudio_result_t r = a->create_builder(&b);

	if (r != AAUDIO_OK) {
		*why = QString::fromUtf8(a->words(r));
		return nullptr;
	}
	a->set_direction(b, input ? AAUDIO_DIRECTION_INPUT : AAUDIO_DIRECTION_OUTPUT);
	a->set_rate(b, rate);
	a->set_channels(b, 1);
	a->set_format(b, AAUDIO_FORMAT_PCM_I16);
	a->set_sharing(b, AAUDIO_SHARING_MODE_SHARED);
	if (input) {
		a->set_preset(b, AAUDIO_INPUT_PRESET_VOICE_COMMUNICATION);
	} else {
		a->set_usage(b, AAUDIO_USAGE_VOICE_COMMUNICATION);
		a->set_content(b, AAUDIO_CONTENT_TYPE_SPEECH);
	}
	r = a->open(b, &s);
	a->delete_builder(b);
	if (r != AAUDIO_OK) {
		*why = QString::fromUtf8(a->words(r));
		return nullptr;
	}
	const int got = a->rate(s);
	*channels = a->channels(s);
	*factor = got > 0 && got % rate == 0 ? got / rate : 0;
	if (!*factor || *channels < 1) {
		*why = QObject::tr("it runs at %1 Hz, %2 channels, for a call at %3 Hz").arg(got).arg(*channels).arg(rate);
		a->close(s);
		return nullptr;
	}
	if ((r = a->start(s)) != AAUDIO_OK) {
		*why = QString::fromUtf8(a->words(r));
		a->close(s);
		return nullptr;
	}
	return s;
}

/* THE AUDIO MANAGER, through the app's context; invalid where there is none. */
static QJniObject voice_audio_manager()
{
	QJniObject context = QNativeInterface::QAndroidApplication::context();

	if (!context.isValid())
		return QJniObject();
	return context.callObjectMethod("getSystemService", "(Ljava/lang/String;)Ljava/lang/Object;",
	                                QJniObject::fromString(QStringLiteral("audio")).object<jstring>());
}

/* THE PHONE IN A CALL, or out of one: MODE_IN_COMMUNICATION (3) routes the
 * call's sound as a call's and gives the volume keys the call's volume;
 * MODE_NORMAL (0) at its end, with the device chosen let go. Whether the
 * audio manager was there to tell. */
static bool voice_mode(bool call)
{
	QJniObject am = voice_audio_manager();

	if (!am.isValid())
		return false;
	if (!call && QNativeInterface::QAndroidApplication::sdkVersion() >= 31)
		am.callMethod<void>("clearCommunicationDevice", "()V");
	am.callMethod<void>("setMode", "(I)V", (jint)(call ? 3 : 0));
	return true;
}

/* THE PHONE IN A TELEPHONE CALL, sec 2110: AudioManager.getMode() reads
 * MODE_IN_CALL (2) for as long as one lasts, though this app set its own
 * mode, and needs no permission (fuzzypickles, Android 16 and 13). ASKED
 * FROM THE SOUND'S THREAD, once a second: a read of the audio service,
 * which may be asked from any thread (QJniObject attaches this one to the
 * VM), where the window's thread may be the one held. */
static bool voice_in_phone_call()
{
	QJniObject am = voice_audio_manager();

	return am.isValid() && am.callMethod<jint>("getMode", "()I") == 2;
}

/* TWO WAYS TO CHOOSE FROM, sec 2112: the loudspeaker and, beside it, an
 * earpiece or a headset. From Android 12 the communication devices the
 * phone offers -- what `voice_route` chooses from; before it the outputs
 * it has (AudioManager.getDevices, Android 6), an earpiece among them
 * where there is one. A tablet or an emulator offers a loudspeaker alone,
 * and Speaker there was a button that changed nothing (fuzzypickles). */
static bool voice_two_ways()
{
	/* AudioDeviceInfo's TYPE_, as `voice_route` names them. */
	static const int quiet[] = { 26, 7, 3, 22, 4, 1 };
	QJniObject am = voice_audio_manager();
	bool loud = false, other = false;
	auto seen = [&](const QJniObject &device) {
		const jint type = device.isValid() ? device.callMethod<jint>("getType", "()I") : -1;

		loud = loud || type == 2;
		for (int q : quiet)
			other = other || type == q;
	};

	if (!am.isValid())
		return false;
	if (QNativeInterface::QAndroidApplication::sdkVersion() >= 31) {
		QJniObject offered = am.callObjectMethod("getAvailableCommunicationDevices", "()Ljava/util/List;");
		const jint n = offered.isValid() ? offered.callMethod<jint>("size", "()I") : 0;

		for (jint i = 0; i < n; i++)
			seen(offered.callObjectMethod("get", "(I)Ljava/lang/Object;", i));
	} else {
		/* GET_DEVICES_OUTPUTS, 2. */
		QJniObject outputs = am.callObjectMethod("getDevices", "(I)[Landroid/media/AudioDeviceInfo;", (jint)2);
		QJniEnvironment env;

		if (outputs.isValid()) {
			const jobjectArray each = outputs.object<jobjectArray>();
			const jsize n = env->GetArrayLength(each);

			for (jsize i = 0; i < n; i++)
				seen(QJniObject::fromLocalRef(env->GetObjectArrayElement(each, i)));
		}
	}
	return loud && other;
}

/* THE LOUDSPEAKER, OR THE QUIET WAY: from Android 12 a communication device
 * chosen from those offered -- a headset first, then the earpiece -- and
 * before it the speakerphone switch. The AudioDeviceInfo type chosen, or
 * -1 where none could be. */
static int voice_route(bool loud)
{
	/* AudioDeviceInfo's TYPE_: BLE headset 26, Bluetooth SCO 7, wired
	 * headset 3, USB headset 22, wired headphones 4, earpiece 1; the
	 * loudspeaker 2. */
	static const int quiet[] = { 26, 7, 3, 22, 4, 1 };
	static const int speaker[] = { 2 };
	QJniObject am = voice_audio_manager();

	if (!am.isValid())
		return -1;
	if (QNativeInterface::QAndroidApplication::sdkVersion() < 31) {
		am.callMethod<void>("setSpeakerphoneOn", "(Z)V", (jboolean)loud);
		return loud ? 2 : 1;
	}
	QJniObject offered = am.callObjectMethod("getAvailableCommunicationDevices", "()Ljava/util/List;");
	const jint n = offered.isValid() ? offered.callMethod<jint>("size", "()I") : 0;
	const int *wanted = loud ? speaker : quiet;
	const size_t wanted_n = loud ? sizeof speaker / sizeof speaker[0] : sizeof quiet / sizeof quiet[0];

	for (size_t w = 0; w < wanted_n; w++)
		for (jint i = 0; i < n; i++) {
			QJniObject device = offered.callObjectMethod("get", "(I)Ljava/lang/Object;", i);

			if (device.isValid() && device.callMethod<jint>("getType", "()I") == wanted[w]
			    && am.callMethod<jboolean>("setCommunicationDevice", "(Landroid/media/AudioDeviceInfo;)Z",
			                               device.object()))
				return wanted[w];
		}
	return -1;
}
#endif

/* THE CALL'S SOUND AND WHAT IT LAST SAID, on the sound's thread (or a
 * test's): the devices, the call's state, its own client handle. The
 * window reads only what is behind `said_lock` and the atomics. */
struct fzn_call_audio_engine {
	fzn_gui_rpc rpc;
	fzn_call_sound_t sound;
	/* THE CALL'S OPUS, opened fresh for each call: an encoder's state is
	 * one call's. NULL where the build has none. */
	struct fzn_call_opus *opus = nullptr;
	fzn_call_audio::source_fn test_source;
	fzn_call_audio::sink_fn test_sink;
	bool test = false;
	/* THE MICROPHONE ALLOWED as of the last look: refused, only the
	 * speaker opens, and a test's source is not read. */
	bool may_record = true;
	uint64_t ticks = 0;
	/* How often the other end's sound began anew, as far as said (sec 2224). */
	unsigned begun_said = 0;
	/* Told to the window's log, on the window's thread. */
	std::function<void(const QString &)> log;

	mutable std::mutex said_lock;
	QString trouble, quality;
	std::atomic<uint32_t> sent{ 0 };
	std::atomic<bool> muted{ false }, opus_on{ false };
	/* WHO IS HEARD, and this end's own voice (sec 2350); MUTED as last said to
	 * the others, and how many of them the log has been told of. */
	QVector<fzn_call_heard_t> heard;
	std::atomic<bool> speaking{ false }, lossy{ false };
	uint64_t spoke_at = 0;
	bool muted_said = false;
	size_t heard_said = 1;

	QTimer *timer = nullptr;
#ifdef FZN_CAMERA_ON
	/* THE DEVICES, chosen on the window's thread, where Qt's media
	 * devices are; opened here. */
	QAudioDevice in_device, out_device;
#endif
	/* The devices open, each at a whole multiple of the call's rate and
	 * its own channel count. */
	QObject *source_device = nullptr, *sink_device = nullptr;
	QIODevice *in = nullptr, *out = nullptr;
	int in_factor = 0, in_channels = 1, out_factor = 0, out_channels = 1;
#ifdef FZN_CALL_VOICE_STREAMS
	const voice_api *voice = nullptr;
	AAudioStream *voice_in = nullptr, *voice_out = nullptr;
	/* WHAT A READ OR A WRITE LAST REFUSED WITH, AAUDIO_OK while none has:
	 * AAUDIO_ERROR_DISCONNECTED as the phone's sound goes another way. */
	aaudio_result_t voice_in_said = AAUDIO_OK, voice_out_said = AAUDIO_OK;
	bool open_voice(int rate, bool quiet);
#endif

	/* A DEVICE TAKEN AWAY MID-CALL, sec 2105: the microphone or the speaker
	 * stopped by the system -- a telephone call answered, headphones put
	 * in -- noticed once a second and opened again until it opens. While
	 * it is away the call sends silence, as muted, and says AWAY to the
	 * other end. `lost_at` when it went, `told_failing` once its first
	 * reopening failed, so a second's retry is not logged each time. */
	bool in_lost = false, out_lost = false, told_failing = false;
	/* WHICH OF THEM THERE WERE as one was lost, sec 2228: the other, never here, is not waited
	 * for. */
	bool had_in = false, had_out = false;
	uint64_t lost_at = 0;
	/* A DEVICE AWAY, by the above; THE PHONE IN A TELEPHONE CALL (sec
	 * 2110), read once a second through `phone_in_call` where the phone
	 * says, whether or not it took the devices: AWAY is either. */
	bool device_away = false, phone_call = false;
	std::function<bool()> phone_in_call;
	/* THIS END AWAY, said to the other end; THE OTHER END AWAY, as it said. */
	std::atomic<bool> away{ false }, other_away{ false };
	/* THE CALL OVER AT THE NODE (sec 2109): its frames refused "the call
	 * ended" or "no such call". The thread stops by itself -- devices
	 * closed, timer stopped, said once -- and the window is told through
	 * `told_over`, on its own thread, where the phone's mode is put back:
	 * a window held, or one that did not hear the end, left the thread
	 * asking a hundred times a second with the microphone open. */
	std::atomic<bool> over{ false };
	std::function<void(const QString &why)> told_over;
	/* THE SYSTEM'S DEVICES CHOSEN AGAIN, on the window's thread, for the
	 * next reopening: headphones put in are the default now. */
	std::function<void()> rechoose;
	/* A TEST'S DEVICES, standing for a device's state and its opening. */
	std::function<bool(bool input)> test_alive, test_reopen;
	bool test_in_up = true, test_out_up = true;

	~fzn_call_audio_engine()
	{
		close();
		fzn_call_sound_stop(&sound); /* its decoders are the codec's */
		fzn_call_opus_close(opus);
	}
	void say_trouble(const QString &t)
	{
		std::lock_guard<std::mutex> hold(said_lock);
		trouble = t;
	}
	void open(bool again = false, bool quiet = false);
	void close();
	void tick(uint64_t now);
	bool hearing() const;
	bool playing() const;
	QString stopped(bool input);
	void mend(uint64_t now);
	void mend_devices(uint64_t now);
	void end(const QString &why);
	bool ended_at_node();
};

#ifdef FZN_CALL_VOICE_STREAMS
/* THE PHONE'S VOICE STREAMS, both or neither: whether they opened. */
bool fzn_call_audio_engine::open_voice(int rate, bool quiet)
{
	QString why;

	voice = voice_api_get();
	voice_in_said = voice_out_said = AAUDIO_OK;
	if (!voice) {
		if (!quiet)
			log(QObject::tr("This phone has no AAudio for a call (Android before 9): its sound goes through "
			                "Qt's devices, with no echo canceller asked for."));
		return false;
	}
	voice_out = voice_open(voice, false, rate, &out_factor, &out_channels, &why);
	if (voice_out && may_record)
		voice_in = voice_open(voice, true, rate, &in_factor, &in_channels, &why);
	if (!voice_out || (may_record && !voice_in)) {
		/* A REOPENING'S FAILURE is logged once by `mend`, not each second. */
		if (!quiet)
			log(QObject::tr("The phone's voice streams did not open (%1): the call's sound goes through Qt's "
			                "devices, with no echo canceller asked for.")
			            .arg(why));
		close();
		return false;
	}
	log(may_record ? QObject::tr("The call's sound is on the phone's voice streams: the echo canceller asked "
	                             "for, at the call's volume.")
	               : QObject::tr("The call is heard on the phone's voice stream, at the call's volume; the "
	                             "microphone is not allowed."));
	return true;
}
#endif

/* THE DEVICES OPENED, on the thread the sound runs on. AGAIN, mid-call
 * (secs 2100, 2105): the call's codec is kept -- the other end decodes
 * what it started with, and a codec changes only before the first frame --
 * so a device that will not take the call's rate is not opened. QUIET, a
 * reopening tried each second: its failure is logged once, by `mend`. */
void fzn_call_audio_engine::open(bool again, bool quiet)
{
	(void)quiet; /* the phone's voice streams' alone */
	if (test) {
		/* THE TEST'S FUNCTIONS ARE THE DEVICES: opened again as it says. */
		if (again) {
			test_in_up = !may_record || !test_reopen || test_reopen(true);
			test_out_up = !test_reopen || test_reopen(false);
		}
		return;
	}
#ifdef FZN_CAMERA_ON
	QAudioFormat fin, fout;
	int rate = (int)fzn_call_sound_rate(&sound);

#ifdef FZN_CALL_VOICE_STREAMS
	if (open_voice(rate, quiet))
		return;
#endif
	QAudioDevice in_dev, out_dev;
	{
		/* CHOSEN ON THE WINDOW'S THREAD, again at a device's loss. */
		std::lock_guard<std::mutex> hold(said_lock);
		in_dev = may_record ? in_device : QAudioDevice();
		out_dev = out_device;
	}
	in_factor = in_dev.isNull() ? 0 : fzn_audio_factor(in_dev, &fin, rate);
	out_factor = out_dev.isNull() ? 0 : fzn_audio_factor(out_dev, &fout, rate);
	/* OPUS ONLY WHERE BOTH DEVICES TAKE ITS RATE, as fuzzypickles' call:
	 * mu-law at 8 kHz otherwise -- at the call's start, never mid-call. */
	if (!again && rate != (int)FZN_ULAW_RATE && ((!in_dev.isNull() && !in_factor) || !out_factor)) {
		(void)fzn_call_sound_codec(&sound, nullptr);
		opus_on = false;
		rate = (int)FZN_ULAW_RATE;
		log(QObject::tr("No device here takes Opus's 48 kHz: the call carries mu-law at 8 kHz."));
		in_factor = in_dev.isNull() ? 0 : fzn_audio_factor(in_dev, &fin, rate);
		out_factor = out_dev.isNull() ? 0 : fzn_audio_factor(out_dev, &fout, rate);
	}
	if (!in_factor && may_record) {
		say_trouble(QObject::tr("No microphone this call can use."));
	} else if (in_factor) {
		auto *source = new QAudioSource(in_dev, fin);
		in_channels = fin.channelCount();
		source_device = source;
		in = source->start();
	}
	if (!out_factor) {
		say_trouble(QObject::tr("No speaker this call can use."));
	} else {
		auto *sink = new QAudioSink(out_dev, fout);
		out_channels = fout.channelCount();
		sink_device = sink;
		out = sink->start();
	}
#else
	(void)again;
	say_trouble(QObject::tr("This build has no sound: it was made without Qt Multimedia."));
#endif
}

/* THE MICROPHONE AND THE SPEAKER RUNNING, as far as this end opened them. */
bool fzn_call_audio_engine::hearing() const
{
	if (test)
		return test_in_up;
	bool up = in != nullptr;
#ifdef FZN_CALL_VOICE_STREAMS
	up = up || voice_in != nullptr;
#endif
	return up;
}

bool fzn_call_audio_engine::playing() const
{
	if (test)
		return test_out_up;
	bool up = out != nullptr;
#ifdef FZN_CALL_VOICE_STREAMS
	up = up || voice_out != nullptr;
#endif
	return up;
}

#ifdef FZN_CAMERA_ON
/* QT'S WORD FOR WHY A DEVICE STOPPED (QAudio::Error's order). */
static QString qt_audio_error_words(int error)
{
	switch (error) {
	case 0:
		return QStringLiteral("no error");
	case 1:
		return QStringLiteral("open error");
	case 2:
		return QStringLiteral("I/O error");
	case 3:
		return QStringLiteral("underrun");
	case 4:
		return QStringLiteral("fatal error");
	default:
		return QStringLiteral("error %1").arg(error);
	}
}
#endif

/* WHY THE MICROPHONE (`input`) OR THE SPEAKER HAS STOPPED, empty while it
 * runs or was never opened: Qt's device stopped, with its error; the
 * phone's stream disconnected or refusing, with AAudio's word. */
QString fzn_call_audio_engine::stopped(bool input)
{
	if (test)
		return (input ? test_in_up : test_out_up) && test_alive && !test_alive(input)
		               ? QStringLiteral("the test's device stopped")
		               : QString();
#ifdef FZN_CALL_VOICE_STREAMS
	if (AAudioStream *s = input ? voice_in : voice_out) {
		const aaudio_result_t said = input ? voice_in_said : voice_out_said;
		const aaudio_stream_state_t state = voice->state(s);

		if (said < 0)
			return QString::fromUtf8(voice->words(said));
		if (state == AAUDIO_STREAM_STATE_DISCONNECTED)
			return QStringLiteral("stream disconnected");
		if (state == AAUDIO_STREAM_STATE_STOPPED || state == AAUDIO_STREAM_STATE_CLOSED)
			return QStringLiteral("stream stopped (state %1)").arg((int)state);
		return QString();
	}
#endif
#ifdef FZN_CAMERA_ON
	if (input && source_device) {
		const auto *source = static_cast<const QAudioSource *>(source_device);

		if (source->state() == QAudio::StoppedState)
			return qt_audio_error_words((int)source->error());
	}
	if (!input && sink_device) {
		const auto *sink = static_cast<const QAudioSink *>(sink_device);

		if (sink->state() == QAudio::StoppedState)
			return qt_audio_error_words((int)sink->error());
	}
#endif
	return QString();
}

/* THE CALL'S SOUND LOOKED AT ONCE A SECOND, on the sound's thread: the
 * phone in a telephone call (sec 2110), its devices (sec 2105); AWAY,
 * said to the other end, while either lasts. */
void fzn_call_audio_engine::mend(uint64_t now)
{
	const QString words = QObject::tr("Your phone is in a telephone call: they hear nothing from you meanwhile, "
	                                  "and are told so.");
	const bool in_call = phone_in_call && phone_in_call();

	if (in_call != phone_call) {
		phone_call = in_call;
		log(in_call ? QObject::tr("The phone is in a telephone call: the other end is told this end is away "
		                          "while it lasts.")
		            : QObject::tr("The phone's telephone call is over: the other end is no longer told this end "
		                          "is away."));
	}
	mend_devices(now);
	away = device_away || phone_call;
	/* SAID HERE TOO, where no device's trouble says more. */
	std::lock_guard<std::mutex> hold(said_lock);
	if (phone_call && trouble.isEmpty())
		trouble = words;
	else if (!phone_call && trouble == words)
		trouble.clear();
}

/* A DEVICE TAKEN AWAY, OPENED AGAIN, sec 2105: looked at once a second, on
 * the sound's thread. A device that stopped is closed and both are opened
 * again at the call's rate; one that will not open yet is tried again at
 * the next second, the call meanwhile sending silence and saying AWAY. */
void fzn_call_audio_engine::mend_devices(uint64_t now)
{
	if (!in_lost && !out_lost) {
		const QString in_why = may_record && hearing() ? stopped(true) : QString();
		const QString out_why = playing() ? stopped(false) : QString();

		if (in_why.isEmpty() && out_why.isEmpty())
			return;
		in_lost = !in_why.isEmpty();
		out_lost = !out_why.isEmpty();
		had_in = hearing();
		had_out = playing();
		lost_at = now;
		told_failing = false;
		device_away = true;
		log(in_lost && out_lost ? QObject::tr("The call's microphone (%1) and speaker (%2) were stopped by the "
		                                      "system: they are opened again.")
		                                  .arg(in_why, out_why)
		    : in_lost ? QObject::tr("The call's microphone was stopped by the system (%1): it is opened again.")
		                        .arg(in_why)
		              : QObject::tr("The call's speaker was stopped by the system (%1): it is opened again.")
		                        .arg(out_why));
		/* HEADPHONES PUT IN are the default now: chosen again, for the
		 * next second's try, where the system's devices are. */
		if (rechoose)
			rechoose();
	}
	close();
	say_trouble(QString());
	open(true, true);
	in_lost = had_in && may_record && !hearing();
	out_lost = had_out && !playing();
	if (!in_lost && !out_lost) {
		device_away = false;
		log(QObject::tr("The call's sound was opened again after %1 ms.").arg(now - lost_at));
		return;
	}
	say_trouble(QObject::tr("Your phone has taken the call's sound -- another call, as a rule: it is opened "
	                        "again as soon as it is let go, and they are told."));
	if (!told_failing) {
		told_failing = true;
		log(in_lost && out_lost ? QObject::tr("The call's microphone and speaker would not open again yet: "
		                                      "tried each second, the other end told the sound is away.")
		    : in_lost ? QObject::tr("The call's microphone would not open again yet: tried each second, the "
		                            "other end told the sound is away.")
		              : QObject::tr("The call's speaker would not open again yet: tried each second, the other "
		                            "end told the sound is away."));
	}
}

void fzn_call_audio_engine::close()
{
#ifdef FZN_CAMERA_ON
	if (source_device)
		static_cast<QAudioSource *>(source_device)->stop();
	if (sink_device)
		static_cast<QAudioSink *>(sink_device)->stop();
#endif
#ifdef FZN_CALL_VOICE_STREAMS
	for (AAudioStream **s : { &voice_in, &voice_out })
		if (*s) {
			voice->stop(*s);
			voice->close(*s);
			*s = nullptr;
		}
#endif
	delete source_device;
	delete sink_device;
	source_device = sink_device = nullptr;
	in = out = nullptr;
}

/* THE CALL OVER AT THE NODE, sec 2109: the sound stops here, once, and
 * the window is told. */
void fzn_call_audio_engine::end(const QString &why)
{
	if (over.exchange(true))
		return;
	close();
	if (timer)
		timer->stop();
	away = false;
	log(QObject::tr("The node says the call is over (%1): its sound is stopped, the microphone closed.").arg(why));
	if (told_over)
		told_over(why);
}

/* A REFUSAL THAT SAYS THE CALL IS OVER, the sound stopped for it: whether
 * it did. */
bool fzn_call_audio_engine::ended_at_node()
{
	if (!fzn_call_sound_over(&rpc.c))
		return false;
	end(QString::fromUtf8(rpc.c.error));
	return true;
}

void fzn_call_audio_engine::tick(uint64_t now)
{
	int16_t played[FZN_CALL_SOUND_FRAME_MAX];
	QVector<int16_t> captured;
	const size_t frame = fzn_call_sound_frame(&sound);

	/* OVER: nothing read, nothing asked, until the window stops it. */
	if (over)
		return;
	/* COUNTED WHATEVER THE NODE ANSWERS (sec 2128): counted only once it
	 * had answered, a node that refused or was away held the count, and a
	 * device lost then was opened again at every turn, or not at all. */
	const uint64_t turn = ticks++;
	sound.muted = muted ? 1 : 0;
	/* A DEVICE TAKEN AWAY, looked at once a second (sec 2105), and the
	 * other end told while it is. */
	if (turn % 50u == 25u) {
		mend(now);
		if (away)
			(void)fzn_call_sound_say_away(&sound, &rpc.c, now);
	}
	/* MUTED SAID, at once and each second: who sees only silence cannot tell it
	 * from somebody who listens (sec 2350). */
	if (sound.muted && (!muted_said || turn % 50u == 10u))
		(void)fzn_call_sound_say_muted(&sound, &rpc.c, now);
	muted_said = sound.muted != 0;
	if (lossy)
		sound.redundant = 1;
	/* OUT: what was captured, at the call's rate, mono -- silence while the
	 * microphone is away, so the call goes on as muted. */
	if (in_lost) {
		captured.fill(0, (int)frame);
	} else if (test_source && may_record) {
		int16_t buf[FZN_CALL_SOUND_FRAME_MAX * 2];
		const size_t n = test_source(buf, sizeof(buf) / sizeof(buf[0]));
		for (size_t i = 0; i < n; i++)
			captured.append(buf[i]);
	} else if (in) {
#ifdef FZN_CAMERA_ON
		fzn_audio_down(in->readAll(), in_factor, in_channels, &captured);
#endif
	}
#ifdef FZN_CALL_VOICE_STREAMS
	else if (voice_in) {
		/* ALL THE MICROPHONE HOLDS, without waiting: a few frames at most. */
		const int32_t room = (int32_t)(FZN_CALL_SOUND_FRAME_MAX * in_factor);
		std::vector<int16_t> buf((size_t)room * (size_t)in_channels);
		QByteArray raw;
		int32_t got = 0;

		while (raw.size() < 8 * room * in_channels * 2 && (got = voice->read(voice_in, buf.data(), room, 0)) > 0)
			raw.append(reinterpret_cast<const char *>(buf.data()), got * in_channels * 2);
		/* REFUSED -- AAUDIO_ERROR_DISCONNECTED as the route changes --
		 * kept for the next look (sec 2105). */
		if (got < 0)
			voice_in_said = got;
		fzn_audio_down(raw, in_factor, in_channels, &captured);
	}
#endif
	uint64_t loud = 0;
	for (const int16_t v : std::as_const(captured))
		loud += (uint64_t)(v < 0 ? -(int)v : v);
	if (!sound.muted && !captured.isEmpty() && loud / (uint64_t)captured.size() >= FZN_CALL_SOUND_SPEAKS)
		spoke_at = now;
	speaking = !sound.muted && spoke_at && now - spoke_at < FZN_CALL_SOUND_SPOKE_MS;
	if (fzn_call_sound_send(&sound, &rpc.c, captured.constData(), (size_t)captured.size(), now) < 0) {
		/* THE CALL OVER, stopped here (sec 2109); any other refusal may
		 * pass, and the next turn tries again. */
		(void)ended_at_node();
		return;
	}
	sent = sound.seq;
	/* IN: whatever arrived, into the jitter buffer; the other end's word.
	 * A call over is heard here too where nothing went out -- the
	 * microphone refused, a codec holding a frame back. */
	if (fzn_call_sound_receive(&sound, &rpc.c) < 0 && ended_at_node())
		return;
	unsigned begun = sound.first.jitter.begun + sound.first.coded.begun;
	if (begun != begun_said) {
		begun_said = begun;
		log(QObject::tr("The other end's sound numbers its frames from the first again, as one started anew in the call: "
		                "it is played from there."));
	}
	other_away = fzn_call_sound_away(&sound, now) == 1;
	{
		fzn_call_heard_t now_heard[FZN_CALL_SOUND_SPEAKERS_MAX];
		const size_t n = fzn_call_sound_heard(&sound, now, now_heard, FZN_CALL_SOUND_SPEAKERS_MAX);

		if (n > heard_said)
			log(QObject::tr("%1 people are heard in the call, each from a buffer of their own.").arg(n));
		heard_said = n > 1u ? n : 1u;
		std::lock_guard<std::mutex> hold(said_lock);
		heard.resize((int)n);
		for (size_t i = 0; i < n; i++)
			heard[(int)i] = now_heard[i];
	}
	/* HOW IT IS HEARD, once a second (sec 1026). */
	if (ticks % 50u == 0u && fzn_call_sound_quality(&sound, &rpc.c, now) == 1) {
		const QString q = sound.trip_ms >= 0
		                          ? QObject::tr("they lose %1%, %2 ms round trip").arg(sound.loss_pct).arg(sound.trip_ms)
		                          : QObject::tr("they lose %1%").arg(sound.loss_pct);
		std::lock_guard<std::mutex> hold(said_lock);
		quality = q;
	}
	/* PLAY: a frame a tick, so the buffer drains as fast as it fills. */
	if (!fzn_call_sound_play(&sound, played))
		return;
	if (out_lost) {
		return; /* the speaker away: nothing to play it on */
	} else if (test_sink) {
		test_sink(played, frame);
	} else if (out && out_factor > 0) {
#ifdef FZN_CAMERA_ON
		out->write(fzn_audio_up(played, frame, out_factor, out_channels));
#endif
	}
#ifdef FZN_CALL_VOICE_STREAMS
	else if (voice_out) {
		const QByteArray wide = fzn_audio_up(played, frame, out_factor, out_channels);
		const aaudio_result_t put =
		        voice->write(voice_out, wide.constData(), (int32_t)(wide.size() / 2 / out_channels), 0);
		if (put < 0)
			voice_out_said = put;
	}
#endif
}

void fzn_call_audio::set_test_no_devices()
{
	fzn_audio_no_devices = true;
}

fzn_call_audio::fzn_call_audio(fzn_notebook_view_ask_t ask, void *ask_ctx)
    : m_ask(ask), m_ask_ctx(ask_ctx), m_life(new QObject)
{
	if (fzn_audio_no_devices)
		set_test_io([](int16_t *, size_t) { return (size_t)0; }, [](const int16_t *, size_t) {});
	else
		/* MADE READY BEFORE A CALL COMES, sec 2208: answering one asked for the
		 * devices, and held the window for seconds where nothing had before. */
		(void)fzn_media_ready();
}

fzn_call_audio::~fzn_call_audio()
{
	stop();
	delete m_engine;
	delete m_life;
}

void fzn_call_audio::log(const QString &line)
{
	if (m_log_told)
		m_log_told(line);
}

/* WHETHER THE MICROPHONE IS ALLOWED NOW, looked at and never asked. */
bool fzn_call_audio::microphone_allowed() const
{
	if (m_test_permission)
		return m_test_permission();
#if defined(FZN_CAMERA_ON) && QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
	if (qApp)
		return qApp->checkPermission(QMicrophonePermission{}) == Qt::PermissionStatus::Granted;
#endif
	return true;
}

bool fzn_call_audio::start(const QString &id, bool muted)
{
	if (id == m_id && running()) {
		look_again();
		return true;
	}
	stop();
	const QByteArray hex = id.toLatin1();
	auto *e = new fzn_call_audio_engine;
	if (fzn_call_sound_start(&e->sound, hex.constData(), clock_ms()) != 0) {
		delete e;
		m_trouble = QObject::tr("That is not a call.");
		return false;
	}
	delete m_engine;
	m_engine = e;
	e->muted = muted;
	fzn_gui_rpc_init(&e->rpc, m_ask, m_ask_ctx);
	m_id = id;
	m_trouble.clear();
	m_refused = false;
	const bool test = m_test_source || m_test_sink;
	e->test = test;
	e->test_source = m_test_source;
	e->test_sink = m_test_sink;
	e->test_alive = m_test_alive;
	e->test_reopen = m_test_reopen;
	e->test_in_up = !test || m_test_source;
	e->test_out_up = !test || m_test_sink;
	/* THE PHONE IN A TELEPHONE CALL, read once a second (sec 2110): the
	 * test's word, or the phone's. */
	e->phone_in_call = m_test_phone_call;
#ifdef FZN_CALL_VOICE_STREAMS
	if (!test)
		e->phone_in_call = voice_in_phone_call;
#endif
	/* THE THREAD'S LOG LINES, to the window's thread. */
	QObject *life = m_life;
	e->log = [this, life](const QString &line) {
		if (QThread::currentThread() == life->thread())
			log(line);
		else
			QMetaObject::invokeMethod(life, [this, line]() { log(line); }, Qt::QueuedConnection);
	};
	/* THE CALL OVER AT THE NODE, told by the thread (sec 2109): stopped
	 * here, on the window's thread -- the phone's mode put back -- and the
	 * host told, to refresh. Another call by then is not stopped. */
	e->told_over = [this, life, e](const QString &why) {
		QMetaObject::invokeMethod(life, [this, e, why]() {
			if (m_engine != e || !running())
				return;
			stop();
			m_trouble = QObject::tr("The call is over: %1.").arg(why);
			if (m_over_told)
				m_over_told();
		}, Qt::QueuedConnection);
	};
	/* OPUS WHERE THE BUILD HAS IT, opened fresh for this call; the devices
	 * may still send it back to mu-law. A test asks for it by its rate. */
	e->opus = fzn_call_opus_open(nullptr);
	if (e->opus && (!test || m_test_rate == (int)FZN_CALL_OPUS_RATE))
		(void)fzn_call_sound_codec(&e->sound, fzn_call_opus_codec(e->opus));
	e->opus_on = e->sound.codec != nullptr;
	/* THE MICROPHONE IS A RUNTIME PERMISSION on a phone (sec 1491): asked
	 * for when a call comes up, never at start-up, where nothing has asked
	 * it yet; a refusal said, and looked at again at each refresh (sec
	 * 2100). Only checked, a phone that never asked opened no microphone
	 * and said nothing. A test's devices are allowed unless the test
	 * stands for the permission. */
	if (!test || m_test_permission) {
		bool undetermined = false;
#if defined(FZN_CAMERA_ON) && QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
		undetermined = !m_test_permission && qApp
		               && qApp->checkPermission(QMicrophonePermission{}) == Qt::PermissionStatus::Undetermined;
		if (undetermined) {
			qApp->requestPermission(QMicrophonePermission{}, m_life, [this, id](const QPermission &p) {
				if (m_id != id)
					return; /* that call is over */
				if (p.status() == Qt::PermissionStatus::Granted) {
					log(QObject::tr("The microphone was allowed: it is opened for the call."));
					reopen();
				} else {
					m_refused = true;
					m_engine->say_trouble(QObject::tr("The microphone was not allowed, so they cannot hear you."));
					log(QObject::tr("The microphone was not allowed: the call is heard here, and they hear nothing."));
				}
			});
		}
#endif
		e->may_record = !undetermined && microphone_allowed();
		if (!undetermined && !e->may_record) {
			m_refused = true;
			e->say_trouble(QObject::tr("The microphone is off for this app -- allow it in its settings."));
			log(QObject::tr("The microphone is not allowed: the call is heard here, and they hear nothing."));
		}
	}
#ifdef FZN_CAMERA_ON
	if (!test) {
		e->in_device = QMediaDevices::defaultAudioInput();
		e->out_device = QMediaDevices::defaultAudioOutput();
		/* CHOSEN AGAIN AT A DEVICE'S LOSS (sec 2105), on the window's
		 * thread where Qt's media devices are; the engine gone by then
		 * -- another call -- told nothing. */
		e->rechoose = [this, life, e]() {
			QMetaObject::invokeMethod(life, [this, e]() {
				if (m_engine != e)
					return;
				const QAudioDevice in = QMediaDevices::defaultAudioInput();
				const QAudioDevice out = QMediaDevices::defaultAudioOutput();
				std::lock_guard<std::mutex> hold(e->said_lock);
				e->in_device = in;
				e->out_device = out;
			}, Qt::QueuedConnection);
		};
	}
#endif
#ifdef FZN_CALL_VOICE_STREAMS
	/* THE PHONE IN A CALL before its streams open, so they are routed as
	 * a call's. */
	if (!test && !voice_mode(true))
		log(QObject::tr("The phone's audio manager was not there: the call's sound is not routed as a call's."));
#endif
	route();
	/* ON A THREAD OF ITS OWN, sec 2100: whatever holds the window's thread
	 * -- a camera waiting for a surface, a long layout -- no longer holds
	 * the call. The devices are made there, so they are that thread's. */
	if (!test || m_test_thread) {
		m_thread = new QThread;
		m_thread->setObjectName(QStringLiteral("call sound"));
		m_on_thread = new QObject;
		m_on_thread->moveToThread(m_thread);
		/* CLOSED ON THE SOUND'S THREAD as it ends, where they were opened. */
		QObject::connect(m_thread, &QThread::finished, m_on_thread, [e]() {
			delete e->timer;
			e->timer = nullptr;
			e->close();
		}, Qt::DirectConnection);
		m_thread->start(QThread::HighPriority);
		QMetaObject::invokeMethod(m_on_thread, [e]() {
			e->open();
			e->timer = new QTimer;
			e->timer->setTimerType(Qt::PreciseTimer);
			e->timer->setInterval(20);
			QObject::connect(e->timer, &QTimer::timeout, [e]() { e->tick(clock_ms()); });
			e->timer->start();
		}, Qt::QueuedConnection);
		log(QObject::tr("The call's sound runs on a thread of its own."));
	} else {
		e->open();
	}
	return true;
}

/* THE DEVICES OPENED AGAIN, the microphone allowed now: on the sound's
 * thread, between two turns. */
void fzn_call_audio::reopen()
{
	fzn_call_audio_engine *e = m_engine;
	auto again = [e]() {
		/* NOT A CALL OVER AT THE NODE (sec 2128), the window not yet
		 * told: the microphone it closed would open again. */
		if (e->over)
			return;
		e->close();
		e->may_record = true;
		e->say_trouble(QString());
		e->open(true);
	};

	if (!e)
		return;
	m_refused = false;
#ifdef FZN_CAMERA_ON
	if (!e->test) {
		const QAudioDevice chosen = QMediaDevices::defaultAudioInput();
		std::lock_guard<std::mutex> hold(e->said_lock);
		e->in_device = chosen;
	}
#endif
	if (m_on_thread)
		QMetaObject::invokeMethod(m_on_thread, again, Qt::QueuedConnection);
	else
		again();
}

void fzn_call_audio::look_again()
{
	if (!running() || !m_refused || !microphone_allowed())
		return;
	log(QObject::tr("The microphone was allowed during the call: it is opened now."));
	reopen();
}

void fzn_call_audio::stop()
{
	if (m_thread) {
		m_thread->quit();
		m_thread->wait();
		delete m_on_thread;
		delete m_thread;
		m_thread = nullptr;
		m_on_thread = nullptr;
	} else if (m_engine) {
		m_engine->close();
	}
#ifdef FZN_CALL_VOICE_STREAMS
	if (running() && m_engine && !m_engine->test)
		(void)voice_mode(false);
#endif
	m_id.clear();
	m_refused = false;
}

/* WHERE THE SOUND GOES, as chosen: said to the phone, or to the test.
 * Nowhere to choose, nothing is said (sec 2112): a tablet's loudspeaker
 * is where its sound goes. */
void fzn_call_audio::route()
{
	if (!can_choose_speaker())
		return;
	if (m_test_route) {
		if (!m_test_route(m_loud))
			log(m_loud ? QObject::tr("The loudspeaker could not be chosen.")
			           : QObject::tr("The earpiece could not be chosen."));
		return;
	}
#ifdef FZN_CALL_VOICE_STREAMS
	const int type = voice_route(m_loud);
	if (type < 0)
		log(m_loud ? QObject::tr("The phone offered no loudspeaker for the call.")
		           : QObject::tr("The phone offered no earpiece or headset for the call."));
	else
		log(type == 2 ? QObject::tr("The call is on the loudspeaker.")
		    : type == 1 ? QObject::tr("The call is on the earpiece.")
		                : QObject::tr("The call is on the headset (Android's device type %1).").arg(type));
#endif
}

/* ONLY WHERE THERE ARE TWO WAYS (sec 2112): the loudspeaker and an earpiece
 * or a headset beside it, asked each time -- a headset comes and goes --
 * and logged as the answer changes. A desktop has no such choice. */
bool fzn_call_audio::can_choose_speaker() const
{
	bool two = false;

	if (m_test_route) {
		two = !m_test_two_ways || m_test_two_ways();
	} else {
#ifdef FZN_CALL_VOICE_STREAMS
		two = voice_two_ways();
#else
		return false;
#endif
	}
	if ((int)two != m_two_ways_said) {
		m_two_ways_said = two;
		if (m_log_told)
			m_log_told(two ? QObject::tr("The phone has an earpiece or a headset beside its loudspeaker: Speaker "
			                             "is offered.")
			               : QObject::tr("The phone offers its loudspeaker alone: no Speaker is offered, the sound "
			                             "being there."));
	}
	return two;
}

void fzn_call_audio::set_speaker(bool loud)
{
	m_loud = loud;
	if (running())
		route();
}

QString fzn_call_audio::trouble() const
{
	if (!m_trouble.isEmpty() || !m_engine)
		return m_trouble;
	std::lock_guard<std::mutex> hold(m_engine->said_lock);
	return m_engine->trouble;
}

QString fzn_call_audio::quality() const
{
	if (!m_engine || !running())
		return QString();
	std::lock_guard<std::mutex> hold(m_engine->said_lock);
	return m_engine->quality;
}

QVector<fzn_call_heard_t> fzn_call_audio::heard() const
{
	if (!m_engine || !running())
		return {};
	std::lock_guard<std::mutex> hold(m_engine->said_lock);
	return m_engine->heard;
}

bool fzn_call_audio::speaking() const { return m_engine && running() && m_engine->speaking; }

void fzn_call_audio::set_lossy()
{
	if (m_engine && !m_engine->lossy.exchange(true))
		log(QObject::tr("Somebody in the call loses this end's sound: each frame of it is said twice from now on."));
}

void fzn_call_audio::set_muted(bool muted)
{
	if (m_engine)
		m_engine->muted = muted;
}

bool fzn_call_audio::muted() const { return m_engine && m_engine->muted; }

bool fzn_call_audio::away() const { return m_engine && running() && m_engine->away; }

bool fzn_call_audio::other_away() const { return m_engine && running() && m_engine->other_away; }

uint32_t fzn_call_audio::frames_sent() const { return m_engine ? m_engine->sent.load() : 0u; }

void fzn_call_audio::set_test_io(source_fn source, sink_fn sink, int rate)
{
	m_test_source = source;
	m_test_sink = sink;
	m_test_rate = rate;
}

QString fzn_call_audio::codec() const
{
	return m_engine && m_engine->opus_on ? QStringLiteral("Opus") : QStringLiteral("mu-law");
}

void fzn_call_audio::tick(uint64_t now_ms)
{
	/* NOT BESIDE THE SOUND'S OWN THREAD: one call's state, one thread. */
	if (!running() || m_thread)
		return;
	m_engine->tick(now_ms);
}
