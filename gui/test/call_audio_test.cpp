/*
 * call_audio_test -- a call's sound between two ends on one scripted node,
 * fuzznet sec 1236, through the test seam in place of the devices: alice's
 * tone reaches bob's speaker after the jitter buffer's three frames, close
 * to what she said; muted, she sends silence and he hears it; the other
 * end's report is said once a second; and a call id of the wrong shape is
 * refused. Sec 2100: a microphone allowed during a call opened at the next
 * look; the sound on a thread of its own, going on while the window's is
 * held; the speaker chosen.
 */
#include "../call_audio.h"
#include "../call_opus.h"

#include <QCoreApplication>
#include <QList>
#include <QStringList>
#include <QThread>
#include <QVector>

#include <atomic>

#include <math.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                     \
	do {                                                                                  \
		checks++;                                                                     \
		if (!(cond)) {                                                                \
			failures++;                                                           \
			fprintf(stderr, "  FAIL call_audio_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                             \
	} while (0)

#define CALL "0123456789abcdef"

/* THE NODE: frames added kept and listed back three a reply, the call's
 * quality reported -- the lines as the typed client sends them. */
static struct {
	char rows[256][480];
	size_t n;
	unsigned sender; /* who the next ones are from (sec 1024) */
} node_frames;

/* THE CALL ENDED AT THE NODE (sec 2109): frames refused so, and counted --
 * asked from the sound's thread. */
static std::atomic<int> node_ended{ 0 }, ended_asks{ 0 };
/* THE NODE REFUSING EVERY FRAME for a while, the call not over (sec 2128). */
static bool node_refuses = false;

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (node_ended && (!strncmp(line, "add frame ", 10) || !strncmp(line, "list frame ", 11))) {
		ended_asks++;
		return (size_t)snprintf(reply, cap, "error the call ended: hung-up\n");
	}
	if (node_refuses)
		return (size_t)snprintf(reply, cap, "error not now\n");
	if (!strncmp(line, "add frame " CALL " ", 10 + 16 + 1)) {
		unsigned stream, piece, pieces;
		unsigned long seq, at;
		char hex[420];

		if (sscanf(line + 10 + 16 + 1, "%u %lu %lu %u %u %419s", &stream, &seq, &at, &piece, &pieces, hex) != 6)
			return (size_t)snprintf(reply, cap, "malformed\n");
		snprintf(node_frames.rows[node_frames.n++ % 256], sizeof(node_frames.rows[0]), "%u,%lu,%lu,%u,%u,%s,%u",
		         stream, seq, at, piece, pieces, hex, node_frames.sender);
		return (size_t)snprintf(reply, cap, "ok sent\n");
	}
	if (!strncmp(line, "list frame " CALL " ", 11 + 16 + 1)) {
		unsigned long long from = strtoull(line + 11 + 16 + 1, NULL, 10);
		size_t used = (size_t)snprintf(reply, cap, "ok %zu %llu", node_frames.n, from), i;

		for (i = (size_t)from; i < node_frames.n && i < from + 3u; i++)
			used += (size_t)snprintf(reply + used, cap - used, " %s", node_frames.rows[i % 256]);
		return used + (size_t)snprintf(reply + used, cap - used, "\n");
	}
	if (!strcmp(line, "get call " CALL " quality"))
		return (size_t)snprintf(reply, cap, "ok 0,sent,95,5,3,0,0\n");
	return (size_t)snprintf(reply, cap, "error no such thing\n");
}

int main(int argc, char **argv)
{
	QCoreApplication app(argc, argv);
	fzn_call_audio alice(node, nullptr), bob(node, nullptr);
	QVector<int16_t> heard;
	int k = 0, phase = 0;

	/* ALICE SAYS A TONE, a frame a tick; BOB SAYS NOTHING. */
	alice.set_test_io(
	        [&phase](int16_t *pcm, size_t cap) {
		        size_t i;
		        for (i = 0; i < 160u && i < cap; i++, phase++)
			        pcm[i] = (int16_t)((phase % 40) * 800 - 16000);
		        return i;
	        },
	        [](const int16_t *, size_t) {});
	bob.set_test_io([](int16_t *, size_t) { return (size_t)0; },
	                [&heard](const int16_t *pcm, size_t n) {
		                for (size_t i = 0; i < n; i++)
			                heard.append(pcm[i]);
	                });
	CHECK(!alice.start("XYZ") && !alice.running() && !alice.trouble().isEmpty(),
	      "a call id of the wrong shape was carried");
	CHECK(alice.start(CALL) && bob.start(CALL) && alice.running() && alice.trouble().isEmpty(),
	      "a call was not carried with the test's devices");

	/* TEN TICKS: alice sends ten frames; bob plays from the third. */
	for (k = 0; k < 10; k++) {
		alice.tick(1000 + 20u * (unsigned)k);
		bob.tick(1000 + 20u * (unsigned)k);
	}
	CHECK(alice.frames_sent() == 10u, "alice did not send a frame a tick");
	CHECK(heard.size() >= 160 * 6 && heard.size() % 160 == 0, "bob did not play a frame a tick once three were held");
	{
		int worst = 0;
		for (int i = 0; i < heard.size(); i++) {
			const int d = abs(heard[i] - ((i % 40) * 800 - 16000));
			worst = d > worst ? d : worst;
		}
		CHECK(worst <= 1024, "what bob heard was not alice's tone");
	}

	/* MUTED: silence goes out, and bob hears it. */
	alice.set_muted(true);
	for (k = 0; k < 8; k++) {
		alice.tick(2000 + 20u * (unsigned)k);
		bob.tick(2000 + 20u * (unsigned)k);
	}
	{
		int last = 0;
		for (int i = heard.size() - 160; i < heard.size(); i++)
			last |= heard[i];
		CHECK(alice.muted() && alice.frames_sent() == 18u && last == 0, "a muted alice was heard, or went quiet");
	}

	/* HOW SHE IS HEARD: said once a second, from the node's report. */
	for (k = 0; k < 50; k++)
		alice.tick(3000 + 20u * (unsigned)k);
	CHECK(alice.quality().startsWith("they lose 5%"), "the other end's report was not said");

	alice.stop();
	CHECK(!alice.running(), "a call stopped was still carried");

#ifdef FZN_OPUS_ON
	/* OPUS WHERE THE BUILD HAS FFmpeg, sec 1254: asked by the test's rate,
	 * 48 kHz; carried on stream 1 in packets far smaller than mu-law's;
	 * played a 20 ms frame a tick, and what carol hears is dave's tone --
	 * its level, and 440 Hz by its zero crossings -- once the codec has
	 * settled. */
	{
		fzn_call_audio carol(node, nullptr), dave(node, nullptr);
		QVector<int16_t> got;
		size_t biggest = 0;
		double said_sq = 0, got_sq = 0;
		int crossings = 0, said_n = 0, t;

		memset(&node_frames, 0, sizeof(node_frames));
		dave.set_test_io(
		        [&said_sq, &said_n](int16_t *pcm, size_t cap) {
			        size_t i;
			        for (i = 0; i < 960u && i < cap; i++, said_n++) {
				        pcm[i] = (int16_t)(8000.0 * sin(2.0 * M_PI * 440.0 * said_n / 48000.0));
				        said_sq += (double)pcm[i] * pcm[i];
			        }
			        return i;
		        },
		        [](const int16_t *, size_t) {}, 48000);
		carol.set_test_io([](int16_t *, size_t) { return (size_t)0; },
		                  [&got](const int16_t *pcm, size_t n) {
			                  for (size_t i = 0; i < n; i++)
				                  got.append(pcm[i]);
		                  },
		                  48000);
		CHECK(dave.start(CALL) && carol.start(CALL) && dave.codec() == "Opus" && carol.codec() == "Opus",
		      "a build with FFmpeg did not carry Opus when the devices took 48 kHz");
		for (t = 0; t < 40; t++) {
			dave.tick(3000 + 20u * (unsigned)t);
			carol.tick(3000 + 20u * (unsigned)t);
		}
		for (size_t r = 0; r < node_frames.n && r < 256u; r++) {
			const size_t len = (size_t)QByteArray(node_frames.rows[r]).split(',').value(5).size() / 2u;
			biggest = len > biggest ? len : biggest;
		}
		CHECK(node_frames.n >= 30u && node_frames.rows[5][0] == '1' && biggest > 0u && biggest < 160u,
		      "Opus did not go on stream 1, a packet each turn, smaller than mu-law's frame");
		/* THE LAST HALF SECOND, past the codec's start. */
		CHECK(got.size() >= 960 * 30 && got.size() % 960 == 0, "carol did not play a 20 ms frame of 960 a tick");
		for (int i = got.size() - 24000; i > 0 && i < got.size(); i++) {
			got_sq += (double)got[i] * got[i];
			crossings += (got[i - 1] < 0) != (got[i] < 0);
		}
		{
			const double said_rms = sqrt(said_sq / (said_n ? said_n : 1)), got_rms = sqrt(got_sq / 24000.0);

			CHECK(got_rms > 0.6 * said_rms && got_rms < 1.4 * said_rms && crossings > 400 && crossings < 480,
			      "what carol heard was not dave's 440 Hz tone at its level");
		}
		carol.stop();
		dave.stop();
	}
#endif

	/* OPUS BOTH WAYS ROUND, sec 1495, with libopus and with FFmpeg's own
	 * encoder -- the only one Android's Qt kit carries, which opens at 120
	 * samples and was refused: a 440 Hz tone, half a second in the call's
	 * 20 ms frames, decoded back as loud within a third and in pitch
	 * within 5 per cent (fuzzypickles' test_call_opus_round_trip). */
	{
		struct fzn_call_opus *any = fzn_call_opus_open(nullptr);
		const bool built = any != nullptr;

		fzn_call_opus_close(any);
		for (const char *name : { (const char *)nullptr, "opus" }) {
			struct fzn_call_opus *o = fzn_call_opus_open(name);
			const fzn_call_codec_t *codec = o ? fzn_call_opus_codec(o) : nullptr;
			QVector<int16_t> back;
			double in_sq = 0, out_sq = 0;
			int cycles = 0, below = 0;

			if (!built)
				break;
			CHECK(codec, name ? "FFmpeg's own Opus encoder did not open" : "Opus did not open");
			if (!codec) {
				fzn_call_opus_close(o);
				continue;
			}
			for (int f = 0; f < 25; f++) {
				int16_t pcm[FZN_CALL_OPUS_FRAME], out[4 * FZN_CALL_OPUS_FRAME];
				uint8_t packet[1500];

				for (int i = 0; i < (int)FZN_CALL_OPUS_FRAME; i++) {
					pcm[i] = (int16_t)(8000.0 * sin(2.0 * M_PI * 440.0 * (f * (int)FZN_CALL_OPUS_FRAME + i) / 48000.0));
					in_sq += (double)pcm[i] * pcm[i];
				}
				const int len = codec->encode(codec->ctx, pcm, FZN_CALL_OPUS_FRAME, packet, sizeof packet);
				const int got = len > 0 ? codec->decode(codec->ctx, packet, (size_t)len, out, 4 * FZN_CALL_OPUS_FRAME) : 0;
				for (int i = 0; i < got; i++)
					back << out[i];
			}
			/* THE SECOND HALF, past the codecs' start-up; a cycle counted
			 * rising through +1000 from below -1000, so the coding noise
			 * about zero is not counted as pitch. */
			for (int i = back.size() / 2; i < back.size(); i++) {
				out_sq += (double)back[i] * back[i];
				if (back[i] < -1000)
					below = 1;
				else if (below && back[i] > 1000) {
					cycles++;
					below = 0;
				}
			}
			const double in_rms = sqrt(in_sq / (25.0 * FZN_CALL_OPUS_FRAME));
			const double out_rms = back.size() > 1 ? sqrt(out_sq / (back.size() - back.size() / 2)) : 0;
			const double hz = back.size() > 1 ? cycles / ((back.size() - back.size() / 2) / 48000.0) : 0;
			CHECK(back.size() >= 12 * (int)FZN_CALL_OPUS_FRAME && fabs(out_rms - in_rms) < in_rms / 3.0
			              && fabs(hz - 440.0) < 22.0,
			      name ? "FFmpeg's own Opus encoder did not carry a tone both ways round"
			           : "Opus did not carry a tone both ways round");
			fzn_call_opus_close(o);
		}
	}
	/* A MICROPHONE ALLOWED DURING THE CALL, sec 2100: refused at the start,
	 * only the speaker opens and the refusal is said; allowed then in the
	 * phone's settings, the next look opens it, and what it hears goes out.
	 * Looked at only while a refusal stands. */
	{
		fzn_call_audio erin(node, nullptr);
		bool allowed = false;
		int asked = 0, read = 0;
		QStringList told;

		memset(&node_frames, 0, sizeof(node_frames));
		erin.set_test_io(
		        [&read](int16_t *pcm, size_t cap) {
			        size_t i;
			        for (i = 0; i < 160u && i < cap; i++)
				        pcm[i] = 1000;
			        read++;
			        return i;
		        },
		        [](const int16_t *, size_t) {});
		erin.set_test_permission([&allowed, &asked]() {
			asked++;
			return allowed;
		});
		erin.on_log([&told](const QString &line) { told << line; });
		CHECK(erin.start(CALL) && erin.trouble().contains("microphone") && told.join("\n").contains("not allowed"),
		      "a microphone refused at the start of a call was not said, nor logged");
		for (k = 0; k < 5; k++)
			erin.tick(5000 + 20u * (unsigned)k);
		CHECK(read == 0 && erin.frames_sent() == 0u, "a microphone refused was read");
		erin.look_again();
		CHECK(erin.trouble().contains("microphone") && read == 0, "a microphone still refused was opened at a look");
		allowed = true;
		CHECK(erin.start(CALL) && erin.trouble().isEmpty() && told.last().contains("allowed during the call"),
		      "a microphone allowed during the call was not opened at the next refresh, nor logged");
		for (k = 0; k < 5; k++)
			erin.tick(5100 + 20u * (unsigned)k);
		CHECK(read == 5 && erin.frames_sent() == 5u, "a microphone allowed during the call was not heard");
		{
			const int looks = asked;
			erin.look_again();
			CHECK(asked == looks, "the permission was looked at again with no refusal standing");
		}
		erin.stop();
	}

	/* ON A THREAD OF ITS OWN, sec 2100: the window's thread held for a
	 * second -- a camera waiting for its surface -- and the call's frames
	 * go on at their 20 ms, captured off the window's thread; the window
	 * told in its log. */
	{
		fzn_call_audio fay(node, nullptr);
		std::atomic<int> off_window{ 0 }, on_window{ 0 };
		QThread *window = QThread::currentThread();
		QStringList told;

		memset(&node_frames, 0, sizeof(node_frames));
		fay.set_test_io(
		        [&off_window, &on_window, window](int16_t *pcm, size_t cap) {
			        size_t i;
			        (QThread::currentThread() == window ? on_window : off_window)++;
			        for (i = 0; i < 160u && i < cap; i++)
				        pcm[i] = 0;
			        return i;
		        },
		        [](const int16_t *, size_t) {});
		fay.set_test_thread(true);
		fay.on_log([&told](const QString &line) { told << line; });
		CHECK(fay.start(CALL) && fay.running(), "a call on the sound's own thread did not start");
		QThread::msleep(1000);
		const uint32_t sent = fay.frames_sent();
		fay.tick(9000);
		CHECK(fay.frames_sent() - sent <= 1u, "a test's tick ran beside the sound's own thread");
		fay.stop();
		CHECK(sent >= 15u && off_window > 0 && on_window == 0,
		      "the call's sound stopped while the window's thread was held, or ran on it");
		{
			const uint32_t after = fay.frames_sent();
			QThread::msleep(100);
			CHECK(!fay.running() && fay.frames_sent() == after, "a call's sound went on after it stopped");
		}
		QCoreApplication::processEvents();
		CHECK(told.join("\n").contains("thread of its own"), "the window's log was not told of the sound's thread");
	}

	/* THE LOUDSPEAKER OR THE EARPIECE, sec 2100: a choice only where the
	 * device has one; kept across calls, said to the device as a call
	 * starts and at once during one. */
	{
		fzn_call_audio gus(node, nullptr);
		QList<bool> routed;

		CHECK(!gus.can_choose_speaker(), "a desktop offered a choice of speaker");
		gus.set_test_io([](int16_t *, size_t) { return (size_t)0; }, [](const int16_t *, size_t) {});
		gus.set_test_route([&routed](bool loud) {
			routed << loud;
			return true;
		});
		gus.set_speaker(true);
		CHECK(gus.can_choose_speaker() && routed.isEmpty() && gus.speaker(),
		      "a speaker chosen with no call was said to the device, or not kept");
		CHECK(gus.start(CALL) && routed == QList<bool>({ true }), "a call did not start on the speaker chosen");
		gus.set_speaker(false);
		CHECK(routed == QList<bool>({ true, false }) && !gus.speaker(), "a speaker chosen during a call was not said at once");
		gus.stop();
	}

	/* A DEVICE TAKEN AWAY MID-CALL, sec 2105: hal's microphone stopped by
	 * the system -- a telephone call answered -- is noticed within a
	 * second, silence goes out meanwhile and ida is told hal is away; it
	 * will not open again for two seconds, tried each second and logged
	 * once; then it opens, hal is heard again, the word stops and ida's
	 * bar would say nothing of it past FZN_CALL_SOUND_AWAY_MS. The codec
	 * is the call's throughout. */
	{
		fzn_call_audio hal(node, nullptr), ida(node, nullptr);
		bool alive = true, opens = false;
		int reopened = 0, read_lost = 0;
		uint64_t t = 20000;
		QStringList told;
		QVector<int16_t> got;

		memset(&node_frames, 0, sizeof(node_frames));
		hal.set_test_io(
		        [&alive, &read_lost](int16_t *pcm, size_t cap) {
			        size_t i;
			        read_lost += !alive;
			        for (i = 0; i < 160u && i < cap; i++)
				        pcm[i] = 3000;
			        return i;
		        },
		        [](const int16_t *, size_t) {});
		hal.set_test_devices([&alive](bool input) { return !input || alive; },
		                     [&opens, &alive, &reopened](bool input) {
			                     if (input && opens) {
				                     alive = true;
				                     reopened++;
			                     }
			                     return !input || opens;
		                     });
		hal.on_log([&told](const QString &line) { told << line; });
		ida.set_test_io([](int16_t *, size_t) { return (size_t)0; },
		                [&got](const int16_t *pcm, size_t n) {
			                for (size_t i = 0; i < n; i++)
				                got.append(pcm[i]);
		                });
		CHECK(hal.start(CALL) && ida.start(CALL), "a call to lose a device in did not start");
		const QString codec = hal.codec();
		auto turns = [&](int n) {
			for (int i = 0; i < n; i++, t += 20) {
				hal.tick(t);
				ida.tick(t);
			}
		};
		turns(60);
		CHECK(!hal.away() && !ida.other_away() && hal.trouble().isEmpty(), "a call with its devices was said away");
		/* THE PHONE TAKES THE MICROPHONE. */
		alive = false;
		const uint32_t before = hal.frames_sent();
		turns(60);
		CHECK(hal.away() && ida.other_away() && !hal.trouble().isEmpty(),
		      "a microphone taken away was not noticed, said here, nor told to the other end");
		CHECK(told.join("\n").contains("microphone was stopped by the system")
		              && told.join("\n").contains("would not open again yet"),
		      "a microphone taken away and not reopening was not logged");
		CHECK(hal.frames_sent() - before >= 55u && read_lost <= 30,
		      "the call stopped sending while the microphone was away, or read it all the same");
		{
			int last = 0;
			for (int i = got.size() - 160; i >= 0 && i < got.size(); i++)
				last |= got[i];
			CHECK(last == 0, "the other end heard anything but silence while the microphone was away");
		}
		turns(60);
		CHECK(told.filter("would not open again yet").size() == 1, "a second's failed reopening was logged each time");
		/* LET GO: opened at the next look, heard again, the word stopped. */
		opens = true;
		turns(60);
		CHECK(reopened >= 1 && !hal.away() && hal.trouble().isEmpty() && told.last().contains("opened again after"),
		      "a microphone let go was not opened again, nor logged");
		CHECK(!got.isEmpty() && got.last() > 1000, "the other end did not hear the microphone opened again");
		turns(150);
		CHECK(!ida.other_away(), "the other end was still said away after its sound came back");
		CHECK(hal.codec() == codec && ida.codec() == codec, "a device opened again changed the call's codec");
		hal.stop();
		ida.stop();
	}

	/* THREE IN A CALL (sec 2350): two speak at once, each on their own codec,
	 * and both are heard; the one who mutes is said so, and no other. */
	{
		fzn_call_audio mia(node, nullptr), ned(node, nullptr), ola(node, nullptr);
		QVector<int16_t> got;
		QStringList told;
		int at[2] = { 0, 0 };
		uint64_t t = 90000;
#ifdef FZN_OPUS_ON
		const int rate = 48000;
#else
		const int rate = 8000;
#endif
		auto tone = [&at, rate](int who, double hz) {
			return [&at, rate, who, hz](int16_t *pcm, size_t cap) {
				size_t i;
				for (i = 0; i < (size_t)rate / 50u && i < cap; i++)
					pcm[i] = (int16_t)(8000.0 * sin(2.0 * M_PI * hz * at[who]++ / rate));
				return i;
			};
		};

		memset(&node_frames, 0, sizeof(node_frames));
		mia.set_test_io([](int16_t *, size_t) { return (size_t)0; },
		                [&got](const int16_t *pcm, size_t n) {
			                for (size_t i = 0; i < n; i++)
				                got.append(pcm[i]);
		                },
		                rate);
		mia.on_log([&told](const QString &line) { told << line; });
		ned.set_test_io(tone(0, 440.0), [](const int16_t *, size_t) {}, rate);
		ola.set_test_io(tone(1, 1000.0), [](const int16_t *, size_t) {}, rate);
		CHECK(mia.start(CALL) && ned.start(CALL) && ola.start(CALL), "fixture: three in a call");
		auto turns = [&](int n) {
			for (int i = 0; i < n; i++, t += 20) {
				node_frames.sender = 1;
				ned.tick(t);
				node_frames.sender = 2;
				ola.tick(t);
				node_frames.sender = 0;
				mia.tick(t);
			}
		};
		/* HOW MUCH OF ONE TONE there is in the last second: the two parted
		 * by correlating with each. */
		auto level = [&got, rate](double hz) {
			double s = 0, c = 0;
			const int n = (int)qMin<qsizetype>(rate, got.size());
			for (int i = 0; i < n; i++) {
				const double v = got[got.size() - n + i], w = 2.0 * M_PI * hz * i / rate;
				s += v * sin(w);
				c += v * cos(w);
			}
			return n ? 2.0 * sqrt(s * s + c * c) / n : 0.0;
		};
		auto of = [&mia](unsigned from) {
			for (const fzn_call_heard_t &h : mia.heard())
				if (h.from == from)
					return h;
			fzn_call_heard_t none;
			memset(&none, 0, sizeof(none));
			none.from = 999;
			return none;
		};
		turns(80);
		CHECK(level(440.0) > 5000.0 && level(1000.0) > 5000.0, "two who spoke at once were not both heard");
		CHECK(of(1).from == 1 && of(1).speaking && of(2).from == 2 && of(2).speaking && !of(1).muted && !of(2).muted,
		      "who speaks was not said, by their numbers");
		CHECK(ned.speaking() && !mia.speaking(), "a microphone's own end was not told whether it speaks");
		CHECK(told.filter("2 people are heard").size() == 1, "two heard at once were not logged, or more than once");
		ola.set_muted(true);
		turns(60);
		CHECK(of(2).muted && !of(2).speaking && !ola.speaking() && !of(1).muted && of(1).speaking,
		      "one who muted was not said to be, or another was");
		CHECK(level(440.0) > 5000.0 && level(1000.0) < 500.0, "one who muted was heard on, or silenced the other");
		ola.set_muted(false);
		turns(10);
		CHECK(!of(2).muted && of(2).speaking, "one who is heard again was still said to be muted");
		mia.stop();
		ned.stop();
		ola.stop();
		CHECK(mia.heard().isEmpty(), "a call over still said who is heard");
	}

	/* A SPEAKER LOST WHERE THERE IS NO MICROPHONE (sec 2228), and the other way round: opened
	 * again once, and that is the end of it. */
	for (const bool speaker : { true, false }) {
		fzn_call_audio may(node, nullptr);
		bool alive = true;
		int tries = 0;
		uint64_t t = 50000;

		memset(&node_frames, 0, sizeof(node_frames));
		may.set_test_io(speaker ? fzn_call_audio::source_fn() : [](int16_t *, size_t) { return (size_t)0; },
		                speaker ? [](const int16_t *, size_t) {} : fzn_call_audio::sink_fn());
		may.set_test_devices([&alive](bool) { return alive; },
		                     [&alive, &tries, speaker](bool input) {
			                     if (input == speaker)
				                     return false; /* there is none */
			                     tries++;
			                     return alive = true;
		                     });
		CHECK(may.start(CALL), "a call with one device did not start");
		for (int i = 0; i < 60; i++, t += 20)
			may.tick(t);
		alive = false;
		for (int i = 0; i < 200; i++, t += 20)
			may.tick(t);
		CHECK(tries == 1 && !may.away() && may.trouble().isEmpty(),
		      "the one device of a call, back, was opened over and over for the one there never was");
		may.stop();
	}

	/* A DEVICE LOST WHILE THE NODE REFUSES (sec 2128): opened again once a
	 * second as ever, at whichever turn the refusals began. */
	for (int first : { 25, 40 }) {
		fzn_call_audio kit(node, nullptr);
		bool alive = true;
		int tries = 0;
		uint64_t t = 60000;

		memset(&node_frames, 0, sizeof(node_frames));
		kit.set_test_io(
		        [](int16_t *pcm, size_t cap) {
			        size_t i;
			        for (i = 0; i < 160u && i < cap; i++)
				        pcm[i] = 3000;
			        return i;
		        },
		        [](const int16_t *, size_t) {});
		kit.set_test_devices([&alive](bool input) { return !input || alive; },
		                     [&tries](bool input) {
			                     tries += input;
			                     return !input;
		                     });
		CHECK(kit.start(CALL), "a call to lose a device in, the node refusing, did not start");
		for (int i = 0; i < first; i++, t += 20)
			kit.tick(t);
		node_refuses = true;
		alive = false;
		for (int i = 0; i < 150; i++, t += 20)
			kit.tick(t);
		node_refuses = false;
		CHECK(tries == 3, "a device lost while the node refused was not opened again once a second");
		kit.stop();
	}

	/* THE MICROPHONE ALLOWED AS THE CALL ENDS AT THE NODE (sec 2128): over,
	 * and the window not yet told, a look opens nothing. */
	{
		fzn_call_audio lee(node, nullptr);
		bool allowed = false;
		int opened = 0;

		memset(&node_frames, 0, sizeof(node_frames));
		lee.set_test_io([](int16_t *, size_t) { return (size_t)0; }, [](const int16_t *, size_t) {});
		lee.set_test_permission([&allowed]() { return allowed; });
		lee.set_test_devices([](bool) { return true; },
		                     [&opened](bool input) {
			                     opened += input;
			                     return true;
		                     });
		CHECK(lee.start(CALL), "a call to end as its microphone is allowed did not start");
		node_ended = 1;
		lee.tick(70000);
		allowed = true;
		CHECK(lee.running() && lee.start(CALL) && opened == 0,
		      "the microphone was opened for a call the node had said is over");
		node_ended = 0;
		lee.stop();
	}

	/* THE CALL OVER AT THE NODE, sec 2109: the window held -- it never
	 * hears the end -- and the sound's thread, its frames refused "the
	 * call ended", stops by itself: asked once, the microphone read no
	 * more, said once; the window, free again, is told and stops it. */
	{
		fzn_call_audio jo(node, nullptr);
		std::atomic<int> read{ 0 };
		int over_told = 0;
		QStringList told;

		memset(&node_frames, 0, sizeof(node_frames));
		jo.set_test_io(
		        [&read](int16_t *pcm, size_t cap) {
			        size_t i;
			        read++;
			        for (i = 0; i < 160u && i < cap; i++)
				        pcm[i] = 0;
			        return i;
		        },
		        [](const int16_t *, size_t) {});
		jo.set_test_thread(true);
		jo.on_log([&told](const QString &line) { told << line; });
		jo.on_over([&over_told]() { over_told++; });
		CHECK(jo.start(CALL) && jo.running(), "fixture: a call on the sound's own thread");
		QThread::msleep(200);
		ended_asks = 0;
		node_ended = 1;
		/* THE WINDOW HELD: no event of its own runs. */
		QThread::msleep(500);
		const int asks = ended_asks, reads = read;
		QThread::msleep(500);
		CHECK(asks >= 1 && asks <= 2 && ended_asks == asks && read == reads,
		      qPrintable(QStringLiteral("a call over at the node went on being asked for (%1 asks, then %2), "
		                                "or its microphone read")
		                         .arg(asks)
		                         .arg(ended_asks.load())));
		CHECK(jo.running() && over_told == 0, "fixture: the window, held, was not yet told");
		QCoreApplication::processEvents();
		CHECK(!jo.running() && over_told == 1 && jo.trouble().contains("over"),
		      "the window was not told the call was over, nor stopped its sound");
		CHECK(told.filter("is over").size() == 1, "the call over was not logged, or logged more than once");
		node_ended = 0;
	}

	/* THE PHONE IN A TELEPHONE CALL, sec 2110: its mode MODE_IN_CALL for as
	 * long as the telephone call lasts, the devices never taken (Android 16
	 * and 13). Away said within a second and told to the other end for the
	 * whole of it, said here, logged once; over, the word stops and the
	 * other end's goes 2.5 s later. */
	{
		fzn_call_audio kim(node, nullptr), lou(node, nullptr);
		bool in_call = false;
		uint64_t t = 40000;
		QStringList told;

		memset(&node_frames, 0, sizeof(node_frames));
		kim.set_test_io([](int16_t *pcm, size_t cap) {
			size_t i;
			for (i = 0; i < 160u && i < cap; i++)
				pcm[i] = 0;
			return i;
		}, [](const int16_t *, size_t) {});
		kim.set_test_phone_call([&in_call]() { return in_call; });
		kim.on_log([&told](const QString &line) { told << line; });
		lou.set_test_io([](int16_t *, size_t) { return (size_t)0; }, [](const int16_t *, size_t) {});
		CHECK(kim.start(CALL) && lou.start(CALL), "fixture: a call for a telephone call to come over");
		auto turns = [&](int n) {
			for (int i = 0; i < n; i++, t += 20) {
				kim.tick(t);
				lou.tick(t);
			}
		};
		turns(60);
		CHECK(!kim.away() && !lou.other_away(), "a call with no telephone call was said away");
		in_call = true;
		turns(60);
		CHECK(kim.away() && lou.other_away() && kim.trouble().contains("telephone call"),
		      "a telephone call was not said here, nor told to the other end");
		turns(300);
		CHECK(kim.away() && lou.other_away() && told.filter("is in a telephone call").size() == 1,
		      "the other end was not told for the whole of a telephone call, or it was logged each second");
		in_call = false;
		turns(60);
		CHECK(!kim.away() && kim.trouble().isEmpty() && !told.isEmpty() && told.last().contains("telephone call is over"),
		      "a telephone call over was still said here, or not logged");
		turns(150);
		CHECK(!lou.other_away(), "the other end was still said away after the telephone call");
		kim.stop();
		lou.stop();
	}

	CHECK(0, "deliberate");
	failures--;
	if (failures) {
		fprintf(stderr, "gui call_audio_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui call_audio_test: all %d checks passed\n", checks);
	return 0;
}
