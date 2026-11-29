/*
 * A CODE READ FROM A PICTURE (sec 1559): the frame made grey, its rows packed
 * end to end as qr/decode.h reads them -- a QImage pads each row to four
 * bytes -- and one scanner kept while the frames keep their size, since a
 * camera hands over thirty a second. Shared by the devices view, which
 * reads join codes (sec 1158), and the contacts view, which reads cards.
 *
 * Built only where the vendored quirc is (FZN_QR_DECODE_ON); without it
 * `built()` is false and `read` finds nothing. The bodies are inline, so
 * every unit including this is compiled with the same flag: the Makefile
 * names them where it sets it.
 */
#ifndef FZN_GUI_QR_FRAME_H
#define FZN_GUI_QR_FRAME_H

#include <QByteArray>
#include <QImage>

#include <stdint.h>
#include <string.h>

#ifdef FZN_QR_DECODE_ON
#include "../qr/decode.h"
#endif

struct fzn_qr_scanner;

class fzn_qr_frame_reader {
public:
	fzn_qr_frame_reader() = default;
	fzn_qr_frame_reader(const fzn_qr_frame_reader &) = delete;
	fzn_qr_frame_reader &operator=(const fzn_qr_frame_reader &) = delete;
	~fzn_qr_frame_reader()
	{
#ifdef FZN_QR_DECODE_ON
		fzn_qr_scanner_free(m_scanner);
#endif
	}

	static bool built()
	{
#ifdef FZN_QR_DECODE_ON
		return true;
#else
		return false;
#endif
	}

	/* THE TEXT OF A CODE IN `frame`, at most `cap` bytes; empty where none
	 * was read, which is most frames of a hand-held camera. */
	QByteArray read(const QImage &frame, size_t cap)
	{
#ifdef FZN_QR_DECODE_ON
		const unsigned w = (unsigned)frame.width(), h = (unsigned)frame.height();
		QByteArray rows, text;

		if (frame.isNull() || !cap)
			return QByteArray();
		const QImage gray = frame.convertToFormat(QImage::Format_Grayscale8);
		if (!m_scanner || m_width != w || m_height != h) {
			fzn_qr_scanner_free(m_scanner);
			m_scanner = fzn_qr_scanner_new(w, h);
			m_width = m_scanner ? w : 0;
			m_height = m_scanner ? h : 0;
			if (!m_scanner)
				return QByteArray();
		}
		rows.resize((int)(w * h));
		for (unsigned y = 0; y < h; y++)
			memcpy(rows.data() + (size_t)y * w, gray.constScanLine((int)y), w);
		text.resize((int)cap);
		const int n = fzn_qr_scan_frame(m_scanner, (const uint8_t *)rows.constData(), w, h,
		                                (uint8_t *)text.data(), cap);
		if (n <= 0)
			return QByteArray();
		text.truncate(n);
		return text;
#else
		(void)frame;
		(void)cap;
		return QByteArray();
#endif
	}

private:
	struct fzn_qr_scanner *m_scanner = nullptr;
	unsigned m_width = 0, m_height = 0;
};

#endif
