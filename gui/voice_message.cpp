/* A voice message recorded and played: voice_message.h, fuzznet sec 1768. */
#include "voice_message.h"

#include "audio_device.h"
#include "hush.h"
#include "media_ready.h"
#include "call_opus.h"

#include <QIODevice>
#include <QObject>
#include <QRandomGenerator>
#include <QTimer>

#include <string.h>

#ifdef FZN_CAMERA_ON
#include <QAudioSink>
#include <QAudioSource>
#include <QCoreApplication>
#include <QMediaDevices>
#if QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
#include <QPermissions>
#endif
#endif

/* libopus' own, at 48 kHz: what a decoder drops from the start. */
#define PRE_SKIP 312u
#define TICK_MS 20
/* What the speaker holds before it starts, so a late tick is not heard. */
#define AHEAD_TICKS 5
/* A DECODER BEGUN IN THE MIDDLE is given this much before what is heard, 80 ms
 * (RFC 7845 4.6), to sound as it would have. */
#define PREROLL 3840u

fzn_voice_message::fzn_voice_message()
        : m_timer(new QTimer), m_writer(new fzn_voice_writer_t), m_fast(new fzn_voice_speed_t)
{
	fzn_voice_speed_begin(m_fast, 100u, 0);
	fzn_hush_add(this, [this]() { pause(); });
	memset(m_writer, 0, sizeof *m_writer);
	memset(&m_reader, 0, sizeof m_reader);
	m_timer->setInterval(TICK_MS);
	m_timer->setTimerType(Qt::PreciseTimer);
	QObject::connect(m_timer, &QTimer::timeout, [this]() { tick(); });
}

fzn_voice_message::~fzn_voice_message()
{
	fzn_hush_remove(this);
	m_told = m_moved = nullptr;
	discard();
	stop();
	delete m_timer;
	delete m_writer;
	delete m_fast;
	fzn_call_opus_close(m_opus);
}

void fzn_voice_message::set_test_io(source_fn source, sink_fn sink)
{
	m_test_source = std::move(source);
	m_test_sink = std::move(sink);
}

/* Whether the build has the codec at all, asked of it once. */
static bool has_opus()
{
	static const bool has = []() {
		fzn_call_opus *o = fzn_call_opus_open(nullptr);
		fzn_call_opus_close(o);
		return o != nullptr;
	}();
	return has;
}

bool fzn_voice_message::ready() { return fzn_media_ready(); }

void fzn_voice_message::when_ready(QObject *context, std::function<void()> then)
{
	fzn_media_when_ready(context, std::move(then));
}

bool fzn_voice_message::can_record() const
{
	if (!has_opus() || !ready())
		return false;
	if (m_test_source)
		return true;
#ifdef FZN_CAMERA_ON
	return !QMediaDevices::defaultAudioInput().isNull();
#else
	return false;
#endif
}

bool fzn_voice_message::can_play() const
{
	if (!has_opus() || !ready())
		return false;
	if (m_test_sink)
		return true;
#ifdef FZN_CAMERA_ON
	return !QMediaDevices::defaultAudioOutput().isNull();
#else
	return false;
#endif
}

void fzn_voice_message::close_devices()
{
#ifdef FZN_CAMERA_ON
	delete m_outputs;
	m_outputs = nullptr;
	if (auto *source = qobject_cast<QAudioSource *>(m_device))
		source->stop();
	else if (auto *sink = qobject_cast<QAudioSink *>(m_device))
		/* AT ONCE, what it was given and has not sounded let go: `stop` may
		 * sound it first, over the call that rings. */
		sink->reset();
#endif
	delete m_device;
	m_device = nullptr;
	m_io = nullptr;
}

bool fzn_voice_message::open_source()
{
	if (m_test_source)
		return true;
#ifdef FZN_CAMERA_ON
	const QAudioDevice in = QMediaDevices::defaultAudioInput();
	QAudioFormat f;

	m_factor = in.isNull() ? 0 : fzn_audio_factor(in, &f, (int)FZN_VOICE_RATE);
	if (m_factor) {
		auto *source = new QAudioSource(in, f);
		m_device = source;
		m_channels = f.channelCount();
		m_io = source->start();
	}
	if (!m_io)
		close_devices();
#endif
	return m_io != nullptr;
}

bool fzn_voice_message::open_sink()
{
	if (m_test_sink)
		return true;
#ifdef FZN_CAMERA_ON
	const QAudioDevice out = fzn_audio_no_devices ? QAudioDevice() : QMediaDevices::defaultAudioOutput();
	QAudioFormat f;

	m_factor = out.isNull() ? 0 : fzn_audio_factor(out, &f, (int)FZN_VOICE_RATE);
	if (m_factor) {
		auto *sink = new QAudioSink(out, f);
		m_device = sink;
		m_channels = f.channelCount();
		sink->setBufferSize(f.bytesForDuration(AHEAD_TICKS * 2 * TICK_MS * 1000));
		m_io = sink->start();
		/* ITS EARPHONE PULLED OUT, the system goes on to the loudspeaker and the
		 * sink says nothing of it. Marked here and acted on at the next tick,
		 * since what tells of it goes with the speaker. */
		auto *outputs = new QMediaDevices;
		m_outputs = outputs;
		QObject::connect(outputs, &QMediaDevices::audioOutputsChanged, outputs, [this, out]() {
			bool there = false;

			/* BY ITS ID: one that is only no longer the default is there. */
			for (const QAudioDevice &o : QMediaDevices::audioOutputs())
				there = there || o.id() == out.id();
			m_gone = m_gone || !there;
		});
	}
	if (!m_io)
		close_devices();
#endif
	return m_io != nullptr;
}

bool fzn_voice_message::record()
{
	if (m_recording)
		return true;
	halt();
	m_trouble.clear();
	m_refused = false;
	if (!can_record()) {
		m_trouble = QObject::tr("There is no microphone here to record with.");
		return false;
	}
	if (m_test_refused) {
		m_refused = true;
		m_trouble = QObject::tr("This may not use the microphone: allow it in the system's settings.");
		return false;
	}
#if defined(FZN_CAMERA_ON) && QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
	if (!m_test_source && qApp) {
		const Qt::PermissionStatus may = qApp->checkPermission(QMicrophonePermission{});

		if (may == Qt::PermissionStatus::Undetermined) {
			/* ASKED, and begun when they allow it; `m_timer` goes with this. */
			qApp->requestPermission(QMicrophonePermission{}, m_timer, [this](const QPermission &said) {
				if (said.status() == Qt::PermissionStatus::Granted) {
					(void)record();
				} else {
					m_refused = true;
					m_trouble = QObject::tr("This may not use the microphone.");
				}
				if (m_told)
					m_told();
			});
			return false;
		}
		if (may == Qt::PermissionStatus::Denied) {
			m_refused = true;
			m_trouble = QObject::tr("This may not use the microphone: allow it in the system's settings.");
			return false;
		}
	}
#endif
	fzn_call_opus_close(m_opus);
	m_opus = fzn_call_opus_open(nullptr);
	if (!m_opus || !fzn_voice_write_begin(m_writer, QRandomGenerator::global()->generate(), PRE_SKIP)
	    || !open_source()) {
		fzn_voice_write_free(m_writer);
		m_trouble = QObject::tr("The microphone would not start.");
		return false;
	}
	m_samples = 0;
	m_pending_n = 0;
	m_said = -1;
	m_full = false;
	m_recording = true;
	m_timer->start();
	return true;
}

int fzn_voice_message::seconds() const
{
	return m_playing || m_paused ? position_ms() / 1000 : (int)(m_samples / FZN_VOICE_RATE);
}

QByteArray fzn_voice_message::finish()
{
	QByteArray out;

	if (!m_recording)
		return out;
	if (m_samples >= FZN_VOICE_RATE / 2u && fzn_voice_write_end(m_writer))
		out = QByteArray((const char *)m_writer->out, (int)m_writer->len);
	else
		m_trouble = QObject::tr("Too short to send: hold on a little longer.");
	discard();
	return out;
}

void fzn_voice_message::discard()
{
	if (!m_recording)
		return;
	m_recording = false;
	m_timer->stop();
	close_devices();
	fzn_voice_write_free(m_writer);
}

/* HOW MANY SAMPLES ARE HEARD of `file`: what its packets hold, to its damage, and no more
 * than its last page says. 0 for no voice message. */
static uint64_t heard_of(const QByteArray &file)
{
	const auto *b = (const uint8_t *)file.constData();
	const uint64_t said = fzn_voice_samples(b, (size_t)file.size());
	uint8_t packet[FZN_VOICE_PACKET_MAX];
	fzn_voice_reader_t r;
	uint64_t holds = 0;
	size_t len = 0;

	if (!fzn_voice_read_open(&r, b, (size_t)file.size()))
		return 0;
	while (fzn_voice_read_packet(&r, packet, &len) == 1)
		holds += fzn_voice_packet_samples(packet, len);
	holds = holds > r.pre_skip ? holds - r.pre_skip : 0;
	return said && said < holds ? said : holds;
}

bool fzn_voice_message::play(const QByteArray &file)
{
	halt();
	m_ended = false;
	if (m_recording)
		return false;
	m_trouble.clear();
	m_file = file;
	if (!fzn_voice_read_open(&m_reader, (const uint8_t *)m_file.constData(), (size_t)m_file.size())) {
		m_trouble = QObject::tr("This is no voice message that can be played.");
		return false;
	}
	fzn_call_opus_close(m_opus);
	m_opus = can_play() ? fzn_call_opus_open(nullptr) : nullptr;
	if (!m_opus || !open_sink()) {
		m_trouble = QObject::tr("There is no speaker here to play it on.");
		return false;
	}
	/* WHAT PLAYS ELSEWHERE in this program is held. */
	fzn_hush(this);
	m_length = heard_of(m_file);
	go_to(0);
	m_said = m_moved_at = -1;
	m_gone = false;
	m_playing = true;
	m_timer->start();
	return true;
}

/* LET GO, and nobody told: what calls it says the rest. */
void fzn_voice_message::halt()
{
	if (!m_playing && !m_paused)
		return;
	m_playing = m_paused = false;
	m_timer->stop();
	close_devices();
	m_file.clear();
	m_samples = 0;
}

void fzn_voice_message::stop()
{
	if (!m_playing && !m_paused)
		return;
	halt();
	m_trouble.clear();
	m_ended = false;
	if (m_told)
		m_told();
}

/* FROM `sample` ON: the file read from its beginning, as nothing in it says where a
 * place is, what lies before passed over by each packet's length and not decoded. */
void fzn_voice_message::go_to(uint64_t sample)
{
	const uint64_t at = qMin(sample, m_length);
	uint64_t before = 0;

	m_base = m_fed = at;
	m_wide.clear();
	fzn_voice_speed_begin(m_fast, (unsigned)m_speed, at > 0);
	if (!fzn_voice_read_open(&m_reader, (const uint8_t *)m_file.constData(), (size_t)m_file.size()))
		return;
	const uint64_t want = at + m_reader.pre_skip;
	for (;;) {
		uint8_t packet[FZN_VOICE_PACKET_MAX];
		const fzn_voice_reader_t here = m_reader;
		size_t len = 0;

		if (fzn_voice_read_packet(&m_reader, packet, &len) != 1)
			break;
		const unsigned holds = fzn_voice_packet_samples(packet, len);
		if (before + holds + PREROLL > want) {
			m_reader = here;
			break;
		}
		before += holds;
	}
	m_skip = want - before;
}

/* WHAT THE SPEAKER HAS AND HAS NOT SOUNDED, in samples of the message. */
uint64_t fzn_voice_message::unheard() const
{
#ifdef FZN_CAMERA_ON
	if (const auto *sink = qobject_cast<const QAudioSink *>(m_device)) {
		const int per = 2 * m_factor * m_channels;
		const qint64 bytes = m_wide.size() + qMax<qint64>(0, sink->bufferSize() - sink->bytesFree());

		return per > 0 ? (uint64_t)(bytes / per) * (unsigned)m_speed / 100u : 0u;
	}
#endif
	return 0;
}

int fzn_voice_message::position_ms() const
{
	if (m_paused)
		return (int)(m_held_at * 1000u / FZN_VOICE_RATE);
	if (!m_playing)
		return 0;
	const uint64_t given = qMin(m_base + fzn_voice_speed_at(m_fast), m_length), left = unheard();
	return (int)((given > left ? given - left : 0u) * 1000u / FZN_VOICE_RATE);
}

int fzn_voice_message::length_ms() const
{
	return m_playing || m_paused ? (int)(m_length * 1000u / FZN_VOICE_RATE) : 0;
}

void fzn_voice_message::pause()
{
	if (!m_playing)
		return;
	m_held_at = (uint64_t)position_ms() * FZN_VOICE_RATE / 1000u;
	m_playing = false;
	m_paused = true;
	m_timer->stop();
	close_devices();
	if (m_told)
		m_told();
}

bool fzn_voice_message::resume()
{
	if (!m_paused || m_recording)
		return false;
	m_trouble.clear();
	if (!can_play() || !open_sink()) {
		m_trouble = QObject::tr("There is no speaker here to play it on.");
		return false;
	}
	fzn_hush(this);
	go_to(m_held_at);
	m_said = m_moved_at = -1;
	m_gone = false;
	m_paused = false;
	m_playing = true;
	m_timer->start();
	return true;
}

void fzn_voice_message::seek(int ms)
{
	const uint64_t at = qMin((uint64_t)qMax(ms, 0) * FZN_VOICE_RATE / 1000u, m_length);

	if (m_paused)
		m_held_at = at;
	else if (m_playing)
		go_to(at);
	m_said = m_moved_at = -1;
}

void fzn_voice_message::set_speed(int percent)
{
	m_speed = qBound((int)FZN_VOICE_SPEED_LEAST, percent, (int)FZN_VOICE_SPEED_MOST);
	if (m_playing)
		fzn_voice_speed_set(m_fast, (unsigned)m_speed);
}

void fzn_voice_message::speaker_gone()
{
	if (!m_playing)
		return;
	m_gone = false;
	m_trouble = QObject::tr("What it played on is gone. Play goes on with what there is now.");
	pause();
}

void fzn_voice_message::tick()
{
	if (m_recording)
		record_tick();
	else if (m_playing)
		play_tick();
	else
		return;
	const bool ended = !m_recording && !m_playing;
	/* HELD BY THIS TICK, which has told. */
	if (ended && m_paused)
		return;
	if (m_playing && m_moved && position_ms() / 100 != m_moved_at) {
		m_moved_at = position_ms() / 100;
		m_moved();
	}
	if (!ended && seconds() == m_said)
		return;
	m_said = seconds();
	if (m_told)
		m_told();
}

void fzn_voice_message::record_tick()
{
	const fzn_call_codec_t *codec = fzn_call_opus_codec(m_opus);
	QVector<int16_t> heard;

	if (m_test_source) {
		int16_t buf[FZN_VOICE_SAMPLES_MAX];
		const size_t n = m_test_source(buf, sizeof buf / sizeof buf[0]);
		for (size_t i = 0; i < n; i++)
			heard.append(buf[i]);
	}
#ifdef FZN_CAMERA_ON
	else if (m_io)
		fzn_audio_down(m_io->readAll(), m_factor, m_channels, &heard);
#endif
	for (const int16_t s : heard) {
		uint8_t packet[FZN_VOICE_PACKET_MAX];

		/* AS LONG AS IT MAY BE: what is recorded stays to be sent. */
		if (m_samples >= (uint64_t)FZN_VOICE_SECONDS_MAX * FZN_VOICE_RATE) {
			if (!m_full)
				m_said = -1; /* told */
			m_full = true;
			m_trouble = QObject::tr("That is as long as one may be.");
			return;
		}
		m_pending[m_pending_n++] = s;
		if (m_pending_n < FZN_CALL_OPUS_FRAME)
			continue;
		m_pending_n = 0;
		const int n = codec->encode(codec->ctx, m_pending, FZN_CALL_OPUS_FRAME, packet, sizeof packet);
		if (n > 0)
			(void)fzn_voice_write_packet(m_writer, packet, (size_t)n, FZN_CALL_OPUS_FRAME);
		m_samples += FZN_CALL_OPUS_FRAME;
	}
}

/* A STEP OF WHAT IS HEARD, at the speed set: 0 at the end. */
size_t fzn_voice_message::more(int16_t *pcm)
{
	const fzn_call_codec_t *codec = fzn_call_opus_codec(m_opus);

	for (;;) {
		uint8_t packet[FZN_VOICE_PACKET_MAX];
		int16_t heard[FZN_VOICE_SAMPLES_MAX];
		const size_t out = fzn_voice_speed_out(m_fast, pcm);
		size_t len = 0;

		if (out || m_fast->ended)
			return out;
		if (m_fed >= m_length || fzn_voice_read_packet(&m_reader, packet, &len) != 1) {
			fzn_voice_speed_end(m_fast);
			continue;
		}
		const int n = codec->decode(codec->ctx, packet, len, heard, FZN_VOICE_SAMPLES_MAX);
		if (n <= 0)
			continue;
		const size_t skip = m_skip < (uint64_t)n ? (size_t)m_skip : (size_t)n;
		m_skip -= skip;
		const size_t give = (size_t)qMin((uint64_t)n - skip, m_length - m_fed);
		m_fed += fzn_voice_speed_in(m_fast, heard + skip, give);
	}
}

void fzn_voice_message::play_tick()
{
#ifdef FZN_CAMERA_ON
	/* ITS SPEAKER GONE, or stopped by its system: it would take nothing for good, and
	 * this stood at one place saying that it played. */
	const auto *speaker = qobject_cast<const QAudioSink *>(m_device);
	if (m_gone || (speaker && speaker->state() == QAudio::StoppedState)) {
		speaker_gone();
		return;
	}
#endif
	for (int frames = 0; frames < AHEAD_TICKS; frames++) {
		int16_t pcm[FZN_VOICE_SPEED_STEP];

#ifdef FZN_CAMERA_ON
		/* THE SPEAKER FIRST TAKES what it left: no more is decoded than it has
		 * room for. */
		if (m_io) {
			const qint64 took = m_wide.isEmpty() ? 0 : m_io->write(m_wide);
			m_wide.remove(0, (int)(took > 0 ? took : 0));
			if (!m_wide.isEmpty())
				return;
		}
#endif
		const size_t n = more(pcm);
		if (!n) {
#ifdef FZN_CAMERA_ON
			/* HEARD TO ITS END before the speaker is let go. */
			if (auto *sink = qobject_cast<QAudioSink *>(m_device))
				if (sink->bytesFree() < sink->bufferSize() && sink->state() == QAudio::ActiveState)
					return;
#endif
			halt();
			m_ended = true;
			return;
		}
		if (m_test_sink) {
			m_test_sink(pcm, n);
			return; /* a test's speaker takes a step a tick */
		}
#ifdef FZN_CAMERA_ON
		m_wide = fzn_audio_up(pcm, n, m_factor, m_channels);
#endif
	}
}
