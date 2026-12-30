/* A voice message recorded and played: voice_message.h, fuzznet sec 1768. */
#include "voice_message.h"

#include "audio_device.h"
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

fzn_voice_message::fzn_voice_message() : m_timer(new QTimer), m_writer(new fzn_voice_writer_t)
{
	memset(m_writer, 0, sizeof *m_writer);
	memset(&m_reader, 0, sizeof m_reader);
	m_timer->setInterval(TICK_MS);
	m_timer->setTimerType(Qt::PreciseTimer);
	QObject::connect(m_timer, &QTimer::timeout, [this]() { tick(); });
}

fzn_voice_message::~fzn_voice_message()
{
	m_told = nullptr;
	discard();
	stop();
	delete m_timer;
	delete m_writer;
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
	if (auto *source = qobject_cast<QAudioSource *>(m_device))
		source->stop();
	else if (auto *sink = qobject_cast<QAudioSink *>(m_device))
		sink->stop();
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
	const QAudioDevice out = QMediaDevices::defaultAudioOutput();
	QAudioFormat f;

	m_factor = out.isNull() ? 0 : fzn_audio_factor(out, &f, (int)FZN_VOICE_RATE);
	if (m_factor) {
		auto *sink = new QAudioSink(out, f);
		m_device = sink;
		m_channels = f.channelCount();
		sink->setBufferSize(f.bytesForDuration(AHEAD_TICKS * 2 * TICK_MS * 1000));
		m_io = sink->start();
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
	stop();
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

int fzn_voice_message::seconds() const { return (int)(m_samples / FZN_VOICE_RATE); }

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

bool fzn_voice_message::play(const QByteArray &file)
{
	stop();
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
	m_samples = 0;
	m_skip = m_reader.pre_skip;
	m_wide.clear();
	m_said = -1;
	m_playing = true;
	m_timer->start();
	return true;
}

void fzn_voice_message::stop()
{
	if (!m_playing)
		return;
	m_playing = false;
	m_timer->stop();
	close_devices();
	m_file.clear();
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

void fzn_voice_message::play_tick()
{
	const fzn_call_codec_t *codec = fzn_call_opus_codec(m_opus);

	for (int frames = 0; frames < AHEAD_TICKS; frames++) {
		uint8_t packet[FZN_VOICE_PACKET_MAX];
		int16_t pcm[FZN_VOICE_SAMPLES_MAX];
		size_t len = 0;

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
		if (fzn_voice_read_packet(&m_reader, packet, &len) != 1) {
#ifdef FZN_CAMERA_ON
			/* HEARD TO ITS END before the speaker is let go. */
			if (auto *sink = qobject_cast<QAudioSink *>(m_device))
				if (sink->bytesFree() < sink->bufferSize() && sink->state() == QAudio::ActiveState)
					return;
#endif
			stop();
			return;
		}
		const int n = codec->decode(codec->ctx, packet, len, pcm, FZN_VOICE_SAMPLES_MAX);
		if (n <= 0)
			continue;
		const size_t skip = m_skip < (uint64_t)n ? (size_t)m_skip : (size_t)n;
		m_skip -= skip;
		m_samples += (uint64_t)n - skip;
		if (m_test_sink)
			m_test_sink(pcm + skip, (size_t)n - skip);
#ifdef FZN_CAMERA_ON
		else
			m_wide = fzn_audio_up(pcm + skip, (size_t)n - skip, m_factor, m_channels);
#endif
		if (m_test_sink)
			return; /* a test's speaker takes a packet a tick */
	}
}
