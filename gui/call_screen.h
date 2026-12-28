/*
 * A screen shown in a call, as pictures: fuzznet sec 2182. Which tile goes
 * next, how fast, and what the other end is missing are `media/screen.h`'s;
 * the frames are `call_video`'s, on the call's stream 3; the pixels are here.
 *
 * THE END THAT SHOWS hands each picture of its screen to `show`, which finds
 * the tiles that changed, and calls `tick` often; the tiles go out as fast as
 * the way there lets them. PNG where a tile fits so -- text and windows, drawn
 * exactly -- else JPEG at the best quality that fits. A screen larger than
 * 2560 either way is shrunk to it.
 *
 * NOTHING GOES before the first picture after `begin`, nor after `end`, which
 * drops the picture held: the two are what a person pressed.
 *
 * THE END THAT LOOKS gives `heard` each frame of stream 3, and is told the
 * screen as it stands. Of several who show at once the first is looked at
 * until it ends. Before its tiles have come, what `overview` was given -- the
 * small picture an older program is shown -- stands in their place.
 */
#ifndef FZN_GUI_CALL_SCREEN_H
#define FZN_GUI_CALL_SCREEN_H

#include <QByteArray>
#include <QImage>
#include <QRect>
#include <QSize>

#include <functional>
#include <stddef.h>
#include <stdint.h>

struct fzn_screen_out;
struct fzn_screen_in;

/* ONE TILE AS A PICTURE of at most `max` bytes, and one read again: null for
 * what is none, or larger than a tile. */
QByteArray fzn_screen_tile_encode(const QImage &tile, size_t max);
QImage fzn_screen_tile_decode(const uint8_t *picture, size_t len);

class fzn_call_screen {
public:
	typedef std::function<bool(const uint8_t *media, size_t len, uint32_t at_ms)> send_t;

	/* `send` puts one frame of at most `max` bytes on the call's stream. */
	fzn_call_screen(send_t send, size_t max);
	~fzn_call_screen();
	fzn_call_screen(const fzn_call_screen &) = delete;
	fzn_call_screen &operator=(const fzn_call_screen &) = delete;

	/* A SHOWING BEGUN and ended. */
	void begin();
	void end();
	bool showing() const { return m_showing; }
	/* THE SCREEN AS IT IS NOW. */
	void show(const QImage &picture);
	/* WHAT IS DUE SENT, at `now_ms`; the end of a showing said again too, as
	 * a word may be lost. False when nothing will be due any more. */
	bool tick(uint64_t now_ms);
	/* THE PICTURE SENT NOW, for its own person, and a small one's bytes
	 * counted against the same rate. */
	QImage own() const { return m_now; }
	void spent(size_t bytes);
	/* WHETHER ANYBODY SAID they see it, since it began. */
	bool seen() const { return m_seen; }
	uint32_t tiles_sent() const { return m_tiles_sent; }
	/* TILES THAT CAME and were no picture alone, not drawn. */
	uint32_t refused() const { return m_refused; }

	/* A FRAME of stream 3 from participant `from`. */
	void heard(uint16_t from, const uint8_t *media, size_t len, uint32_t at_ms, uint64_t now_ms);
	/* A SMALL PICTURE from `from`: true when it is of the screen looked at,
	 * and so none of a camera. */
	bool overview(uint16_t from, const QImage &small, uint64_t now_ms);
	/* THE SCREEN LOOKED AT, null for none. */
	QImage picture(uint64_t now_ms) const;
	uint16_t from() const { return m_from; }
	/* WHETHER each of its tiles has come. */
	bool whole() const;
	/* TOLD of each change and of its end. The picture is asked for when it is
	 * drawn and let go again: a copy kept would have the whole screen copied
	 * for every tile that comes. */
	void on_change(std::function<void()> told) { m_told = told; }
	/* LOOKED AT NO MORE: the call ended, or another began. */
	void forget();

private:
	void drop();

	send_t m_send;
	size_t m_max;
	struct fzn_screen_out *m_out;
	struct fzn_screen_in *m_in;
	bool m_showing = false, m_seen = false;
	int m_over_left = 0;
	uint64_t m_over_ms = 0;
	QImage m_now;
	QSize m_next;
	uint32_t m_tiles_sent = 0, m_refused = 0;
	uint16_t m_from = 0;
	QImage m_view;
	std::function<void()> m_told;
};

#endif /* FZN_GUI_CALL_SCREEN_H */
