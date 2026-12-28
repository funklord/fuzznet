/*
 * A DEVICE'S SOUND AND OURS: what `gui/call_audio.h` and `gui/voice_message.h`
 * share of reaching a microphone or a speaker at a rate of their own, mono.
 * Built where Qt Multimedia is (FZN_CAMERA_ON).
 */
#ifndef FZN_GUI_AUDIO_DEVICE_H
#define FZN_GUI_AUDIO_DEVICE_H

/* NO DEVICE FOR ANYTHING OF THIS PROCESS THAT WOULD SOUND: a test's (fzn_call_audio::
 * set_test_no_devices sets it, for a call and for a device made to ring). */
inline bool fzn_audio_no_devices = false;

#ifdef FZN_CAMERA_ON

#include <QAudioDevice>
#include <QAudioFormat>
#include <QByteArray>
#include <QVector>

#include <stdint.h>

/* HOW A DEVICE IS RUN AT `rate`: at that rate, mono, when it can; else at its
 * own rate when that is a whole multiple, by this many. 0 when it cannot. */
static inline int fzn_audio_factor(const QAudioDevice &dev, QAudioFormat *f, int rate)
{
	f->setSampleFormat(QAudioFormat::Int16);
	f->setChannelCount(1);
	f->setSampleRate(rate);
	if (dev.isFormatSupported(*f))
		return 1;
	QAudioFormat pref = dev.preferredFormat();
	pref.setSampleFormat(QAudioFormat::Int16);
	if (pref.sampleRate() % rate || !dev.isFormatSupported(pref))
		return 0;
	*f = pref;
	return pref.sampleRate() / rate;
}

/* WHAT A MICROPHONE GAVE, averaged down, and the channels folded to one. */
static inline void fzn_audio_down(const QByteArray &raw, int factor, int channels, QVector<int16_t> *out)
{
	const auto *s = reinterpret_cast<const int16_t *>(raw.constData());
	const int per = factor * channels;

	for (int i = 0; per > 0 && i + per <= (int)(raw.size() / 2); i += per) {
		int sum = 0;
		for (int k = 0; k < per; k++)
			sum += s[i + k];
		out->append((int16_t)(sum / per));
	}
}

/* WHAT A SPEAKER IS GIVEN, repeated up to its rate and channels. */
static inline QByteArray fzn_audio_up(const int16_t *pcm, size_t n, int factor, int channels)
{
	QVector<int16_t> wide;
	const int repeat = factor * channels;

	wide.reserve((int)n * repeat);
	for (size_t i = 0; i < n; i++)
		for (int k = 0; k < repeat; k++)
			wide.append(pcm[i]);
	return QByteArray(reinterpret_cast<const char *>(wide.constData()), (int)wide.size() * 2);
}

#endif
#endif
